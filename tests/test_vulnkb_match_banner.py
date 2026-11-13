"""Banner-layer matcher tests. Synthetic CPEs and RFC 5737 addresses only; no network."""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

import pytest

from scanengine.vulnkb.match_banner import (
    application_cpe,
    evaluate_nvd_configuration,
    match_banner_layer,
    parse_cpe,
)
from scanengine.vulnkb.observe import ObservedService, banner_names_distro
from scanengine.vulnkb.store import CpeMatch, CveRecord, VulnStore

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m5b"
SERVICES = FIXTURES / "banners" / "services.synthetic.json"
RFC5737 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
EVIDENCE = ("10.0", "8.9p1", "7.4", "2.4.52", "1.18.0")   # plan §8a: never used in fixtures
CPE = "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*"


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


def _m(cve, criteria, *, config=0, node=0, op="OR", vulnerable=True, negate=False, parent=None,
       **bounds):
    return CpeMatch(cve_id=cve, config_index=config, node_index=node, operator=op, negate=negate,
                    parent_operator=parent, criteria=criteria, vulnerable=vulnerable, **bounds)


def _svc(**kw) -> ObservedService:
    base = dict(device="192.0.2.10", port=443, banner="Acme Widget 1.2.3", cpe=None,
                cpes=("cpe:/a:acme:widget:1.2.3",), version="1.2.3")
    base.update(kw)
    return ObservedService(**base)


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    rows = {
        "CVE-0000-0001": [_m("CVE-0000-0001", CPE)],
        "CVE-0000-0002": [_m("CVE-0000-0002", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                             version_start_including="1.0", version_end_excluding="1.2.3")],
        "CVE-0000-0003": [_m("CVE-0000-0003", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                             version_end_including="2.0")],
    }
    for cve, matches in rows.items():
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", 7.5, "3.1", None))
        s.replace_cpe_matches(cve, matches)
    yield s
    s.close()


def test_banner_match_on_plain_upstream_cpe(store):
    out = match_banner_layer([_svc(cpes=(CPE,))], store)
    assert [(b.cve_id, b.suppressed) for b in out] == [("CVE-0000-0001", False),
                                                       ("CVE-0000-0003", False)]
    assert out[0].service.device == "192.0.2.10" and out[0].service.port == 443


def test_nmap_cpe22_and_cpe23_are_equivalent(store):
    a = match_banner_layer([_svc(cpes=("cpe:/a:acme:widget:1.2.3",))], store)
    b = match_banner_layer([_svc(cpes=(CPE,))], store)
    assert [x.cve_id for x in a] == [x.cve_id for x in b]


def test_distro_named_banner_is_not_reported_from_nvd(store):
    out = match_banner_layer([_svc(banner="Acme Widget 1.2.3 Ubuntu-1ubuntu0.1")], store)
    assert out and all(b.suppressed and b.suppression_reason == "distro-named-banner" for b in out)


def test_debian_and_el7_tokens_also_suppress(store):
    for banner in ("Acme Widget 1.2.3 Debian-1+deb0u1", "Acme Widget 1.2.3-1.el7"):
        out = match_banner_layer([_svc(banner=banner)], store)
        assert out and all(b.suppressed for b in out), banner


def test_distro_token_boundaries():
    assert not banner_names_distro(_svc(banner="Acme Widget 1.2.3 (Linux)"))
    assert not banner_names_distro(_svc(banner="almanac model7 el10x"))
    assert banner_names_distro(_svc(cpes=("cpe:/o:canonical:ubuntu_linux",)))
    assert banner_names_distro(_svc(banner="widget 1.0-2.el9_3"))


def test_versionless_cpe_emits_no_banner_match(store):
    assert match_banner_layer([_svc(cpes=("cpe:/a:acme:widget",), version=None)], store) == []
    assert match_banner_layer([_svc(cpes=("cpe:/o:acme:os:1",), version="1.2.3")], store) == []


def test_version_from_cpe_when_service_version_missing(store):
    out = match_banner_layer([_svc(version=None)], store)
    assert [b.cve_id for b in out] == ["CVE-0000-0001", "CVE-0000-0003"]


def test_range_excluding_end_does_not_match_the_end(store):
    assert "CVE-0000-0002" not in [b.cve_id for b in match_banner_layer([_svc()], store)]
    hit = match_banner_layer([_svc(cpes=("cpe:/a:acme:widget:1.2.2",), version="1.2.2")], store)
    assert "CVE-0000-0002" in [b.cve_id for b in hit]


def test_and_configuration_requires_all_children():
    both = [_m("C", CPE, op="AND"),
            _m("C", "cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*", op="AND")]
    assert not evaluate_nvd_configuration(both, CPE, "1.2.3")
    either = [_m("C", CPE), _m("C", "cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*")]
    assert evaluate_nvd_configuration(either, CPE, "1.2.3")


def test_and_configuration_with_platform_needs_platform_evidence():
    os_cpe = "cpe:2.3:o:example:os:*:*:*:*:*:*:*:*"
    tree = [_m("C", CPE, node=0, parent="AND"),
            _m("C", os_cpe, node=1, parent="AND", vulnerable=False)]
    assert not evaluate_nvd_configuration(tree, CPE, "1.2.3")
    assert evaluate_nvd_configuration(tree, CPE, "1.2.3", context_cpes=("cpe:/o:example:os:1",))


def test_negated_node_and_platform_only_hit_do_not_match():
    os_cpe = "cpe:2.3:o:example:os:1:*:*:*:*:*:*:*"
    assert not evaluate_nvd_configuration([_m("C", CPE, negate=True)], CPE, "1.2.3")
    assert not evaluate_nvd_configuration([_m("C", os_cpe, vulnerable=False)], CPE, "1.2.3",
                                          context_cpes=("cpe:/o:example:os:1",))


def test_nvd_split_update_field_matches_nmap_version():
    tree = [_m("C", "cpe:2.3:a:acme:widget:9.9:p9:*:*:*:*:*:*")]
    assert evaluate_nvd_configuration(tree, "cpe:/a:acme:widget:9.9p9", "9.9p9")
    assert not evaluate_nvd_configuration(tree, "cpe:/a:acme:widget:9.9p8", "9.9p8")


def test_parse_cpe_and_application_cpe():
    assert parse_cpe("cpe:/a:acme:widget:1.2.3").version == "1.2.3"
    assert parse_cpe("cpe:2.3:a:ac\\:me:widget:*:*:*:*:*:*:*:*").vendor == "ac:me"
    assert parse_cpe("not-a-cpe") is None
    svc = _svc(cpes=("cpe:/o:acme:os:1", "cpe:/a:acme:widget:1.2.3"))
    assert application_cpe(svc) == "cpe:/a:acme:widget:1.2.3"
    assert application_cpe(_svc(cpes=("cpe:/o:acme:os:1",))) is None


def test_fixture_services_suppression(store):
    services = json.loads(SERVICES.read_text())
    observed = [ObservedService(device=s["device"], port=s["port"], banner=s["banner"], cpe=None,
                                cpes=tuple(s["cpes"]), version=s["version"] or None,
                                service=s["service"]) for s in services]
    out = match_banner_layer(observed, store)
    assert {b.service.device for b in out if not b.suppressed} == {"192.0.2.10"}
    assert {b.service.device for b in out if b.suppressed} == {"192.0.2.11", "203.0.113.9",
                                                                "203.0.113.10"}


def test_rfc5737_only_in_fixtures():
    for path in FIXTURES.rglob("*"):
        if not path.is_file():
            continue
        for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])",
                             path.read_text(errors="ignore")):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            assert any(addr in n for n in RFC5737), (path.name, ip)


def test_fixtures_do_not_use_the_evidence_versions():
    services = json.loads(SERVICES.read_text())
    for s in services:
        for text in [s["banner"], s["version"], *s["cpes"]]:
            tokens = set(re.split(r"[\s:/()]+", text))
            assert not tokens & set(EVIDENCE), text


# fix wave 3 item 6 (Spark review #6): vulnerable_hit only from a node that evaluated true
def test_wave3_item6_a_hit_inside_a_false_node_does_not_count():
    """One config, parent OR, two nodes. Node 0: platform context only (vulnerable=False),
    true because the service also exposes that CPE. Node 1: AND of our product (hit) and
    another product we did not observe (miss), so node 1 is false. The only true node holds
    no vulnerable hit, so the CVE must not be reported."""
    rows = [
        _m("CVE-0000-0601", "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*", node=0, op="OR",
           vulnerable=False, parent="OR"),
        _m("CVE-0000-0601", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", node=1, op="AND",
           parent="OR", version_end_excluding="2.0"),
        _m("CVE-0000-0601", "cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*", node=1, op="AND",
           parent="OR"),
    ]
    assert evaluate_nvd_configuration(rows, CPE, "1.2.3",
                                      context_cpes=("cpe:/o:vendor:platform",)) is False


def test_wave3_item6_a_hit_in_the_true_node_still_counts():
    rows = [
        _m("CVE-0000-0602", "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*", node=0, op="OR",
           vulnerable=False, parent="OR"),
        _m("CVE-0000-0602", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", node=1, op="OR",
           parent="OR", version_end_excluding="2.0"),
    ]
    assert evaluate_nvd_configuration(rows, CPE, "1.2.3",
                                      context_cpes=("cpe:/o:vendor:platform",)) is True


def test_wave3_item6_a_negated_node_is_not_vulnerable_evidence():
    """Node 1 is negated and its vulnerable entry is a miss, so the node evaluates true; a
    negated node never supplies the vulnerable hit. Node 0 (platform) is true too, but holds
    no vulnerable entry, so nothing is reported."""
    rows = [
        _m("CVE-0000-0603", "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*", node=0, op="OR",
           vulnerable=False, parent="AND"),
        _m("CVE-0000-0603", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", node=1, op="OR",
           parent="AND", negate=True, version_end_excluding="1.0"),
    ]
    assert evaluate_nvd_configuration(rows, CPE, "1.2.3",
                                      context_cpes=("cpe:/o:vendor:platform",)) is False
