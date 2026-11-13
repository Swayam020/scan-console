"""Distro-layer tests, including the mandatory Ubuntu backport test. Synthetic only; no network."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from scanengine.vulnkb.match_banner import match_banner_layer
from scanengine.vulnkb.match_distro import (
    UBUNTU_PACKAGE_BY_SERVICE,
    infer_ubuntu_release,
    match_distro_layer,
    parse_ubuntu_banner,
    resolve_ubuntu_package,
)
from scanengine.vulnkb.model import analyse_vulns, write_vulns_json
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import CpeMatch, CveRecord, OvalPackageState, VulnStore

FX = Path(__file__).resolve().parent / "fixtures" / "m5b" / "distro" / "backport-widgetd.json"
CVE = "CVE-0000-2001"


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


def _load():
    return json.loads(FX.read_text())


def _svc(**kw) -> ObservedService:
    s = dict(_load()["service"])
    s["cpes"] = tuple(s["cpes"])
    s.update(kw)
    return ObservedService(cpe=None, **s)


def _store(tmp_path, *, oval=None) -> VulnStore:
    fx = _load()
    store = VulnStore(tmp_path / "vulnkb.sqlite")
    store.initialize()
    for n in fx["nvd"]:
        store.upsert_cve(CveRecord(n["cve"], None, None, "synthetic", n["cvss"], n["cvss_version"],
                                   None))
        store.replace_cpe_matches(n["cve"], [CpeMatch(
            cve_id=n["cve"], config_index=0, node_index=0, operator="OR", negate=False,
            parent_operator=None, criteria=n["criteria"], vulnerable=True,
            version_end_including=n["end_including"])])
    for o in fx["oval"] if oval is None else oval:
        store.upsert_oval(OvalPackageState(o["release"], o["package"], o["cve"],
                                           o["fixed_version"], o["usn"], "vulnerable"))
    return store


def test_raw_nvd_would_hit_without_the_distro_rule(tmp_path):
    store = _store(tmp_path)
    plain = _svc(banner="WidgetD 9.9p9")
    assert [(b.cve_id, b.suppressed) for b in match_banner_layer([plain], store)] == [(CVE, False)]


def test_ubuntu_backport_is_not_reported_from_nvd(tmp_path):
    """Mandatory (plan Task 8): patched Ubuntu build, same upstream version."""
    store = _store(tmp_path)
    findings = analyse_vulns([_svc()], store)
    out = tmp_path / "vulns.json"
    write_vulns_json(findings, out)
    data = json.loads(out.read_text())
    assert not [f for f in data if f["cve"] == CVE and (f["source"] == "nvd"
                                                         or f["confidence"] == "banner")]
    assert not any("confirmed" in f for f in data)
    assert data == []   # the fix is in, so the CVE is absent altogether


def test_ubuntu_backport_infers_release_from_unique_package_version(tmp_path):
    store = _store(tmp_path)
    svc = _svc(distro_release=None)
    [decision] = match_distro_layer([svc], store, match_banner_layer([svc], store))
    assert (decision.decision, decision.release) == ("fixed", "jammy")
    assert analyse_vulns([svc], store) == []


def test_unpatched_ubuntu_version_is_distro_confidence_not_banner(tmp_path):
    store = _store(tmp_path)
    svc = _svc(banner="WidgetD 9.9p9 Ubuntu-1ubuntu0.4")
    [f] = analyse_vulns([svc], store)
    assert (f.cve, f.source, f.confidence, f.status) == (CVE, "oval", "distro", "vulnerable")
    assert f.cvss == 9.8 and f.cvss_version == "3.1"
    assert "confirmed" not in f.to_json()


def test_ambiguous_package_version_is_unverified_not_nvd(tmp_path):
    oval = [{"release": r, "package": "widgetd", "cve": CVE, "fixed_version": "1:9.9p9-1ubuntu0.5",
             "usn": None} for r in ("jammy", "noble")]
    store = _store(tmp_path, oval=oval)
    svc = _svc(distro_release=None)
    [d] = match_distro_layer([svc], store, match_banner_layer([svc], store))
    assert d.decision == "unverified" and d.release is None
    [f] = analyse_vulns([svc], store)
    assert (f.source, f.status) == ("oval", "distro-patched, unverified")
    assert f.confidence != "distro"


def test_unknown_package_version_is_unverified_not_nvd(tmp_path):
    store = _store(tmp_path)
    svc = _svc(distro_release=None, banner="WidgetD 9.9p9 Ubuntu-7ubuntu9.9")
    [f] = analyse_vulns([svc], store)
    assert (f.source, f.status) == ("oval", "distro-patched, unverified")


def test_unknown_service_without_package_mapping_is_unverified(tmp_path):
    store = _store(tmp_path)
    svc = _svc(package=None)    # widget/widgetd are not in the product table
    assert resolve_ubuntu_package(svc) is None
    [f] = analyse_vulns([svc], store)
    assert (f.source, f.status) == ("oval", "distro-patched, unverified")


def test_missing_oval_row_is_unverified(tmp_path):
    store = _store(tmp_path, oval=[{"release": "jammy", "package": "widgetd", "cve": "CVE-0000-2002",
                                    "fixed_version": "1:9.9p9-1ubuntu0.5", "usn": None}])
    [f] = analyse_vulns([_svc()], store)
    assert f.status == "distro-patched, unverified"


def test_no_fix_in_release_is_vulnerable(tmp_path):
    store = _store(tmp_path, oval=[{"release": "jammy", "package": "widgetd", "cve": CVE,
                                    "fixed_version": None, "usn": None}])
    [f] = analyse_vulns([_svc()], store)
    assert (f.source, f.confidence) == ("oval", "distro")


def test_product_table_maps_sshd_apache_httpd_nginx():
    assert UBUNTU_PACKAGE_BY_SERVICE["sshd"] == "openssh-server"
    assert UBUNTU_PACKAGE_BY_SERVICE["apache httpd"] == "apache2"
    assert UBUNTU_PACKAGE_BY_SERVICE["httpd"] == "apache2"
    assert UBUNTU_PACKAGE_BY_SERVICE["nginx"] == "nginx"
    assert "http" not in UBUNTU_PACKAGE_BY_SERVICE
    base = dict(device="192.0.2.30", port=22, cpe=None, version=None)
    ssh = ObservedService(banner="SSH-2.0-OpenSSH_6.6p6 Ubuntu-1ubuntu1",
                          cpes=("cpe:/a:openbsd:openssh:6.6p6",), **base)
    assert resolve_ubuntu_package(ssh) == "openssh-server"
    web = ObservedService(banner="Apache httpd 2.9.9 ((Ubuntu))",
                          cpes=("cpe:/a:apache:http_server:2.9.9",), **base)
    assert resolve_ubuntu_package(web) == "apache2"
    generic = ObservedService(banner="", cpes=(), service="http", **base)
    assert resolve_ubuntu_package(generic) is None
    by_service = ObservedService(banner="", cpes=(), service="ssh", **base)
    assert resolve_ubuntu_package(by_service) == "openssh-server"
    clash = ObservedService(banner="nginx 9.9 Ubuntu-1", cpes=("cpe:/a:apache:http_server:9.9",), **base)
    assert resolve_ubuntu_package(clash) is None


def test_debian_named_banner_is_unverified_not_nvd(tmp_path):
    store = _store(tmp_path)
    svc = _svc(banner="WidgetD 9.9p9 Debian-1+deb0u1")
    [d] = match_distro_layer([svc], store, match_banner_layer([svc], store))
    assert d.decision == "unverified"
    [f] = analyse_vulns([svc], store)
    assert f.source == "oval" and f.status == "distro-patched, unverified"


def test_parse_ubuntu_banner_forms():
    assert parse_ubuntu_banner("SSH-2.0-OpenSSH_9.9p9 Ubuntu-1ubuntu0.5").full == "9.9p9-1ubuntu0.5"
    assert parse_ubuntu_banner("OpenSSH 9.9p9 Ubuntu 1ubuntu0.5 (Ubuntu Linux; protocol 2.0)"
                               ).debian_revision == "1ubuntu0.5"
    assert parse_ubuntu_banner("Apache httpd 2.9.9 ((Ubuntu))") is None
    assert parse_ubuntu_banner("WidgetD 9.9p9") is None


def test_infer_release_unique_none_and_several(tmp_path):
    store = _store(tmp_path)
    parsed = parse_ubuntu_banner("WidgetD 9.9p9 Ubuntu-1ubuntu0.5")
    assert infer_ubuntu_release(store, "widgetd", parsed) == "jammy"
    assert infer_ubuntu_release(store, "widgetd", replace(parsed, full="9.9p9-9ubuntu9")) is None
