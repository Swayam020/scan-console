"""Finding #2 (ui-3's sweep of a real scan, 28 Nov): a Windows host whose SSH nmap reads as
"OpenSSH for_Windows_<n>" (version "for_Windows_<n>", CPE cpe:/a:openbsd:openssh:for_windows_<n>)
got every "OpenSSH before X" CVE back to 2003, because the version comparator sorts a leading
word before any number, so the version read as older than every bound. A version that does not
start with a number is not a version the banner layer can compare: no banner match (fail closed,
the same as "no version -> nothing"). Synthetic CVE ids, versions and RFC 5737 addresses only."""
from __future__ import annotations

import json

import pytest

from scanengine import vulns
from scanengine.vulnkb.match_banner import match_banner_layer, service_version
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import CpeMatch, CveRecord, VulnStore

ANY = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
WIN = "for_Windows_8.6"
WIN_CPE = "cpe:/a:openbsd:openssh:for_windows_8.6"


def _m(cve, **bounds):
    return CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                    parent_operator=None, criteria=ANY, vulnerable=True, **bounds)


@pytest.fixture
def kb(tmp_path):
    path = tmp_path / "vulnkb.sqlite"
    s = VulnStore(path)
    s.initialize()
    rows = {
        "CVE-0000-1001": _m("CVE-0000-1001", version_end_excluding="3.7.1"),   # ancient: never on 8.6
        "CVE-0000-1002": _m("CVE-0000-1002", version_end_excluding="9.0"),     # 8.6p1 is in range
        "CVE-0000-1003": _m("CVE-0000-1003", version_start_including="9.0"),   # newer only
    }
    for cve, m in rows.items():
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", 7.5, "3.1", None))
        s.replace_cpe_matches(cve, [m])
    yield s, path
    s.close()


def _svc(version, cpes=(WIN_CPE,), banner=f"OpenSSH {WIN} protocol 2.0"):
    return ObservedService(device="198.51.100.7", port=22, banner=banner, cpe=None, cpes=cpes,
                           version=version, service="ssh")


def test_a_word_led_version_is_no_version():
    assert service_version(_svc(WIN), WIN_CPE) is None
    assert service_version(_svc(None), WIN_CPE) is None                      # from the CPE too
    assert service_version(_svc("unknown"), WIN_CPE) is None
    assert service_version(_svc("8.6p1"), WIN_CPE) == "8.6p1"                 # numbers unchanged
    assert service_version(_svc(None, cpes=("cpe:/a:openbsd:openssh:8.6p1",)),
                           "cpe:/a:openbsd:openssh:8.6p1") == "8.6p1"


@pytest.mark.parametrize("version", [WIN, None, "for_windows_8.6", "Windows_8.6"])
def test_windows_openssh_gets_no_banner_match(kb, version):
    store, _ = kb
    assert match_banner_layer([_svc(version)], store) == []


def test_a_numeric_openssh_still_matches_only_its_range(kb):
    store, _ = kb
    out = match_banner_layer([_svc("8.6p1", cpes=("cpe:/a:openbsd:openssh:8.6p1",),
                                   banner="OpenSSH 8.6p1 protocol 2.0")], store)
    assert [b.cve_id for b in out] == ["CVE-0000-1002"]


def test_the_run_writes_no_vulns_for_the_windows_host(kb, tmp_path):
    _, path = kb
    run = tmp_path / "run"
    run.mkdir()
    devices = [{"id": "198.51.100.7", "ports": [{"port": 22, "service": "ssh",
                                                 "product": f"OpenSSH {WIN} protocol 2.0",
                                                 "version": WIN, "cpes": [WIN_CPE]}]}]
    res = vulns.run_vulns(run, devices, store_path=path)
    assert res.state == "done", res.reason
    assert json.loads((run / vulns.VULNS_JSON).read_text())["vulns"] == []
