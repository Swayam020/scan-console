"""FIX 2 (Swayam 30 Nov, "Send it now"; pen rulings 30 Nov): a version field that names no one version ("X or earlier", "X or
later", "X+", "X - Y", "X to Y", "between X and Y", "5.X", "X or Y", "<= X") is never matched to CVEs. nmap's
"MariaDB 10.3.23 or earlier unauthorized" (version "10.3.23 or earlier") gave one desktop 64 "possible, version banner only"
rows in run 20261130_120518, because the matcher read the first word as an exact version. The honest answer is "version not
exact (…): not matched", recorded per port in vulns.json and counted in the stage's counts. The rule reads the version field
only, never the product name; it never falls back to the CPE's version. Vectors from several products and distros
(UNKNOWN-ENV-30N): tests/fixtures/inexact_versions.json, shared with the UI's copy of the rule. Synthetic data and RFC 5737
addresses only; no network."""
import json
from pathlib import Path

import pytest

import scanengine.vulnkb.http as vulnkb_http
from scanengine import vulns
from scanengine.parsers import parse_nmap
from scanengine.vulnkb.match_banner import inexact_version, match_banner_layer, service_version
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import CpeMatch, CveRecord, VulnStore

VECTORS = json.loads((Path(__file__).resolve().parent / "fixtures" / "inexact_versions.json").read_text())
WIDGET = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("the lookup must not touch the network")
    monkeypatch.setattr("socket.socket", blocked)
    monkeypatch.setattr(vulnkb_http, "https_get", blocked)


@pytest.mark.parametrize("product, version", VECTORS["inexact"], ids=[f"{p} {v}" for p, v in VECTORS["inexact"]])
def test_a_version_that_names_no_one_version_is_not_exact(product, version):
    assert inexact_version(version) is True


@pytest.mark.parametrize("product, version", VECTORS["exact"], ids=[f"{p} {v}" for p, v in VECTORS["exact"]])
def test_an_exact_version_stays_exact(product, version):
    assert inexact_version(version) is False


def test_the_vectors_cover_several_products_each_with_an_exact_pair():
    products = lambda rows: {p.split()[0] for p, _ in rows}
    need = {"OpenSSH", "Apache", "nginx", "MySQL", "MariaDB", "Microsoft", "Samba"}
    assert need <= products(VECTORS["inexact"]) and need <= products(VECTORS["exact"])


@pytest.mark.parametrize("text", ["1" * 65536, "1." * 32768, "1a" * 32768, "1 " * 32768], ids=["digits", "dots", "letters", "spaces"])
def test_the_rule_is_linear_on_a_64_kib_field(text):
    """review 2462b4b4 SHOULD 1: nothing limits the field's length (parsers.py copies it); the old alternative 8 took 65 s here."""
    import time
    t = time.thread_time()                          # NEXT 326: thread CPU, not the wall clock
    inexact_version(text)
    assert time.thread_time() - t < 1.0


def test_none_and_empty_are_not_inexact():
    assert inexact_version(None) is False and inexact_version("") is False


def _svc(version, *, banner="Acme Widget", cpes=("cpe:/a:acme:widget:1.2.3",)):
    return ObservedService(device="192.0.2.40", port=3306, banner=banner, cpe=None, cpes=cpes, version=version)


def test_an_inexact_version_gives_no_service_version_and_no_cpe_fallback():
    assert service_version(_svc("1.2.3 or earlier"), "cpe:/a:acme:widget:1.2.3") is None   # the CPE's 1.2.3 is not used
    assert service_version(_svc("1.2.3"), "cpe:/a:acme:widget:1.2.3") == "1.2.3"
    assert service_version(_svc("9.6p1 Ubuntu 3ubuntu13.15"), "cpe:/a:acme:widget") == "9.6p1"


def test_the_product_name_never_trips_the_rule():
    assert service_version(_svc("1.0", banner="Before Widget or earlier"), "cpe:/a:acme:widget") == "1.0"


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    for cve, bounds in (("CVE-0000-0101", {"version_end_including": "99.0"}),
                        ("CVE-0000-0102", {"version_start_including": "1.0", "version_end_excluding": "2.0"})):
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", 7.5, "3.1", None))
        s.replace_cpe_matches(cve, [CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                                             parent_operator=None, criteria=WIDGET, vulnerable=True, **bounds)])
    yield s
    s.close()


@pytest.mark.parametrize("version", ["1.2.3 or earlier", "1.2.3 or later", "1.2+", "1.0 - 1.9", "1.x", "1.2 or 1.3",
                                     "between 1.0 and 1.9", "<= 1.5"])
def test_an_inexact_version_matches_no_cve(store, version):
    assert match_banner_layer([_svc(version)], store) == []


def test_an_exact_version_still_matches(store):
    assert sorted(b.cve_id for b in match_banner_layer([_svc("1.2.3")], store)) == ["CVE-0000-0101", "CVE-0000-0102"]


def test_the_exact_nmap_string_parses_to_a_version_that_is_not_exact(tmp_path):
    xml = tmp_path / "versions.xml"
    xml.write_text('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.41" addrtype="ipv4"/>'
                   '<ports><port protocol="tcp" portid="3306"><state state="open"/>'
                   '<service name="mysql" product="MariaDB" version="10.3.23 or earlier" extrainfo="unauthorized">'
                   '<cpe>cpe:/a:mariadb:mariadb</cpe></service></port></ports></host></nmaprun>')
    port = parse_nmap(xml)["192.0.2.41"]["ports"][0]
    assert port["product"] == "MariaDB 10.3.23 or earlier unauthorized" and port["version"] == "10.3.23 or earlier"
    assert inexact_version(port["version"]) is True


def _kb(path):
    s = VulnStore(path)
    s.initialize()
    for cve, criteria in (("CVE-0000-0201", "cpe:2.3:a:mariadb:mariadb:*:*:*:*:*:*:*:*"),
                          ("CVE-0000-0202", WIDGET)):
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", 7.5, "3.1", None))
        s.replace_cpe_matches(cve, [CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                                             parent_operator=None, criteria=criteria, vulnerable=True,
                                             version_end_including="99.0")])
    s.close()
    return path


def test_the_step_records_the_port_and_counts_it_and_the_exact_port_still_matches(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    devices = [
        {"id": "192.0.2.41", "ports": [{"port": 3306, "proto": "tcp", "service": "mysql", "version": "10.3.23 or earlier",
                                        "product": "MariaDB 10.3.23 or earlier unauthorized", "cpes": ["cpe:/a:mariadb:mariadb"]}]},
        {"id": "192.0.2.42", "ports": [{"port": 443, "proto": "tcp", "service": "https", "version": "1.2.3",
                                        "product": "Acme Widget 1.2.3", "cpes": ["cpe:/a:acme:widget:1.2.3"]}]},
    ]
    res = vulns.run_vulns(run, devices, _kb(tmp_path / "kb.sqlite"))
    assert res.state == "done", res.reason
    data = json.loads((run / "vulns.json").read_text())
    assert [(r["device"], r["cve"]) for r in data["vulns"]] == [("192.0.2.42", "CVE-0000-0202")]   # the MariaDB rows: gone
    assert data["version_not_exact"] == [{"device": "192.0.2.41", "port": 3306, "proto": "tcp", "version": "10.3.23 or earlier"}]   # proto: NEXT 274b
    assert res.counts["versions_not_exact"] == 1
    assert vulns.load_version_not_exact(run) == data["version_not_exact"]


def test_a_run_with_only_exact_versions_writes_the_key_empty(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    devices = [{"id": "192.0.2.42", "ports": [{"port": 443, "proto": "tcp", "version": "1.2.3", "product": "Acme Widget 1.2.3",
                                               "cpes": ["cpe:/a:acme:widget:1.2.3"]}]}]
    res = vulns.run_vulns(run, devices, _kb(tmp_path / "kb.sqlite"))
    assert json.loads((run / "vulns.json").read_text())["version_not_exact"] == [] and res.counts["versions_not_exact"] == 0
    assert vulns.load_version_not_exact(run) == []
    assert vulns.load_version_not_exact(tmp_path / "no-such-run") is None


# --- the report says it (pen ruling 30 Nov): Appendix B's port line, and the stage's count in "What it recorded" ----------

def test_the_report_names_the_port_the_lookup_left_unmatched_and_counts_it(tmp_path):
    import re
    from html import unescape

    import test_report_context as trc
    from scanengine.report import render_annex, render_main
    from scanengine.run import StageState
    trc.make_site(tmp_path)
    from scanengine.site import load_site
    site = load_site(trc.SITE, root=tmp_path)
    stages = {**trc.STAGES, "vulns": StageState(state="done", counts={"services": 4, "versions_not_exact": 1, "matches": 0})}
    over = {"vulns.json": {"knowledge_base": {}, "vulns": [], "ruled_out": [],
                           "version_not_exact": [{"device": "192.0.2.5", "port": 445, "version": "3.X - 4.X"}]}}
    ctx = trc.build_ctx(tmp_path / "a", site, over=over, stages=stages)
    marked = [(v["id"], v["port"], v["not_exact"]) for v in ctx["appendix_versions"] if v["not_exact"]]
    assert marked == [("192.0.2.5", 445, "3.X - 4.X")]
    page = render_main(ctx) + render_annex(ctx)                                # NEXT 168 R1: v2 main + annex
    text = lambda h: re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", h)))
    annex_b = re.search(r'<section[^>]*id="annex-b".*?(?=<section|</body>)', page, re.S).group(0)
    assert "version not exact (3.X - 4.X): not matched" in text(annex_b)
    assert text(page).count("version not exact") == 1                         # that port only
    assert "versions_not_exact=1" in text(page)                                # the stage table's "What it recorded"


def test_a_run_written_before_the_key_marks_no_port(tmp_path):
    import test_report_context as trc
    trc.make_site(tmp_path)
    from scanengine.site import load_site
    ctx = trc.build_ctx(tmp_path / "b", load_site(trc.SITE, root=tmp_path),
                        over={"vulns.json": {"knowledge_base": {}, "vulns": [], "ruled_out": []}})
    assert all(v["not_exact"] is None for v in ctx["appendix_versions"])
