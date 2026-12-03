"""NEXT 461 Fix A (461-DESIGN-3D): the product versions an HTTP header already discloses (the Server
header's `webserver`, the tech detect's `tech` — httpx reads both, no new probe) join the vulns KB
lookup as banner-only rows: "version seen in an HTTP header, exploitability not proven", the KEV flag
from the KB. No new tier (VULN-ACCURACY-29N: banner evidence stays possible, never counted). Synthetic
only: RFC 5737 addresses, invented CVE ids, a made-up KB (tests/vuln_fixture.build_store)."""
import json
from pathlib import Path

from helpers import make_scope
from vuln_fixture import build_store, plant_run, vport

from scanengine import inventory, vulns
from scanengine.report_vulns import (POSSIBLE_REASONS, POSSIBLE_SHORT, REASON_ORDER, label,
                                     reason_of, summary_point, vulns_context)
from scanengine.vulnkb.header_products import header_versions
from scanengine.vulnkb.store import CpeMatch, CveRecord, KevRecord, VulnStore

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
PHP_KEV, PHP_PLAIN = "CVE-0000-4610", "CVE-0000-4611"     # invented, as the fixture's own ids
NGINX_CVE = "CVE-0000-4612"
HEADER_WORDS = "version seen in an HTTP header, exploitability not proven"


def _cpe(cve: str, vp: str) -> CpeMatch:
    return CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                    parent_operator=None, criteria=f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*:*",
                    vulnerable=True, version_end_including="99.0")


def kb_with_php(path: Path) -> Path:
    """The fixture's KB plus two PHP 8.4.26 CVEs (one KEV): the shape of the missed flaw."""
    build_store(path)
    s = VulnStore(path)
    s.initialize()
    for cve in (PHP_KEV, PHP_PLAIN):
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", 9.8, "3.1", None))
        s.replace_cpe_matches(cve, [_cpe(cve, "php:php")])
    s.upsert_cve(CveRecord(NGINX_CVE, None, None, "synthetic", 5.0, "3.1", None))
    s.replace_cpe_matches(NGINX_CVE, [_cpe(NGINX_CVE, "nginx:nginx")])
    s.upsert_kev(KevRecord(PHP_KEV, None, None, None, None))
    s.close()
    return path


def hx(ip: str, port: int, webserver: str = "", tech: tuple = ()) -> dict:
    return {"url": f"http://{ip}:{port}", "port": port, "status_code": 200,
            "title": "", "webserver": webserver, "tech": list(tech)}


def run_with(tmp_path, hosts: dict, http_rows: list[dict]):
    run = plant_run(tmp_path / "run", hosts)
    (run / "httpx.json").write_text("\n".join(json.dumps(r) for r in http_rows) + "\n")
    devices = inventory.build(run, {}, make_scope(["192.0.2.0/24"]))
    res = vulns.run_vulns(run, devices, kb_with_php(tmp_path / "kb.sqlite"))
    assert res.state == "done", res
    rows = json.loads((run / "vulns.json").read_text())["vulns"]
    return run, devices, res, rows


def row_for(rows, device, port, cve):
    return next((r for r in rows if r["device"] == device and r["port"] == port
                 and r["cve"] == cve), None)


# -- the parser: only a full (major.minor.patch) version of a known product is looked up ------------
def test_a_server_header_is_read_with_a_full_version():
    got = header_versions("Apache/2.4.52 (Ubuntu)", [])
    assert [(p.vendor, p.product, p.version) for p in got] == [("apache", "http_server", "2.4.52")]
    assert got[0].text == "Apache/2.4.52 (Ubuntu)"        # the raw header, so a distro token still shows


def test_the_tech_entry_reads_x_powered_by_php():
    got = header_versions("", ["PHP:8.4.26"])
    assert [(p.vendor, p.product, p.version) for p in got] == [("php", "php", "8.4.26")]


def test_only_a_full_version_is_looked_up():
    assert header_versions("nginx/1.18", []) == []
    assert header_versions("", ["PHP:8.4"]) == []
    assert header_versions("Microsoft-IIS/10.0", []) == []      # two parts: no lookup
    assert header_versions("", ["PHP:8.4.26 or later"]) == []   # not one exact version


def test_a_bare_product_name_gets_no_lookup():
    assert header_versions("nginx", ["PHP"]) == []


def test_an_unknown_product_is_never_guessed():
    assert header_versions("Foo/1.2.3", ["Bar:2.3.4"]) == []


def test_one_product_seen_twice_on_one_header_is_one_row():
    got = header_versions("Apache/2.4.52", ["Apache:2.4.52"])
    assert len(got) == 1 and got[0].version == "2.4.52"


# -- the missed case: PHP 8.4.26 in X-Powered-By, nmap saw the web port with no product -------------
def test_the_missed_php_flaw_is_a_banner_only_kev_row_shown_first(tmp_path):
    hosts = {"192.0.2.10": [vport(80, "http", "", "", [])],
             "192.0.2.11": [vport(80, "http", "", "", [])]}
    # each web port's version is disclosed only by a header (no nmap product to win over it):
    # .10 by X-Powered-By (the missed case), .11 by a plain Server header
    _run, devices, res, rows = run_with(
        tmp_path, hosts, [hx("192.0.2.10", 80, tech=("PHP:8.4.26",)),
                          hx("192.0.2.11", 80, webserver="nginx/1.18.0")])
    kev = row_for(rows, "192.0.2.10", 80, PHP_KEV)
    assert kev is not None
    assert kev["confidence"] == "banner" and kev["status"] == "possible, version banner only"
    assert kev["kev"] is True and kev["disclosed_in"] == "http-header"
    assert kev["cvss"] == 9.8                       # context only, never a tier
    assert res.counts["services_from_headers"] == 2
    vctx = vulns_context(rows, devices, None)
    assert vctx["possible_by_reason"]["banner_header_only"] == 3
    groups = vctx["appendix_unverified"]["rows"]
    assert groups[0]["kev"] == [PHP_KEV] and groups[1]["kev"] == []      # the KEV group leads
    assert groups[0]["reason"] == POSSIBLE_REASONS["banner_header_only"]
    assert "1 of them known exploited: check those first" in summary_point(vctx)


# -- duplicates: nmap wins on the same (device, port, vendor:product) --------------------------------
def test_nmap_seen_version_wins_and_the_header_adds_no_duplicate(tmp_path):
    nmap = [vport(80, "http", "Apache httpd", "2.4.52", ["cpe:/a:apache:http_server:2.4.52"])]
    _run, _devices, res, rows = run_with(
        tmp_path, {"192.0.2.16": nmap}, [hx("192.0.2.16", 80, webserver="Apache/2.4.52")])
    mine = [r for r in rows if r["device"] == "192.0.2.16" and r["cve"] == "CVE-0000-0301"]
    assert len(mine) == 1 and "disclosed_in" not in mine[0]     # nmap's row, not the header's
    assert "services_from_headers" not in res.counts            # only when non-zero (like httpx_rows_dropped)


def test_an_nmap_product_with_no_usable_version_does_not_hide_the_header(tmp_path):
    # nmap named the product but no version (nothing it can match); the header's full version is
    # the only one the lookup can use, so the header row stands
    nmap = [vport(80, "http", "Apache httpd", "", ["cpe:/a:apache:http_server"])]
    _run, _devices, res, rows = run_with(
        tmp_path, {"192.0.2.17": nmap}, [hx("192.0.2.17", 80, webserver="Apache/2.4.52")])
    mine = [r for r in rows if r["device"] == "192.0.2.17" and r["cve"] == "CVE-0000-0301"]
    assert len(mine) == 1 and mine[0]["disclosed_in"] == "http-header"
    assert res.counts["services_from_headers"] == 1


def test_a_word_led_nmap_version_is_no_version_either(tmp_path):
    # match_banner reads no version that does not start with a digit, so this nmap row matches
    # nothing and the header's full version must not be hidden behind it
    nmap = [vport(80, "http", "Apache httpd", "for_Windows_9.5",
                  ["cpe:/a:apache:http_server"])]
    _run, _devices, res, rows = run_with(
        tmp_path, {"192.0.2.18": nmap}, [hx("192.0.2.18", 80, webserver="Apache/2.4.52")])
    mine = [r for r in rows if r["device"] == "192.0.2.18" and r["cve"] == "CVE-0000-0301"]
    assert len(mine) == 1 and mine[0]["disclosed_in"] == "http-header"


def test_a_header_row_with_a_distro_token_is_treated_as_an_nmap_banner_is(tmp_path):
    nmap = [vport(80, "http", "Apache httpd", "2.4.52 (Ubuntu)",
                  ["cpe:/a:apache:http_server:2.4.52"])]
    _run, _devices, _res, rows = run_with(
        tmp_path,
        {"192.0.2.13": nmap, "192.0.2.14": [vport(80, "http", "", "", [])]},
        [hx("192.0.2.14", 80, webserver="Apache/2.4.52 (Ubuntu)")])
    nmap_row = row_for(rows, "192.0.2.13", 80, "CVE-0000-0301")
    head_row = row_for(rows, "192.0.2.14", 80, "CVE-0000-0301")
    assert nmap_row["status"] == head_row["status"] == "distro-patched, unverified"
    assert head_row["disclosed_in"] == "http-header" and nmap_row.get("disclosed_in") is None


# -- words: the report and the console carry the same sentence --------------------------------------
def test_the_header_reason_is_the_one_sentence_everywhere():
    assert POSSIBLE_REASONS["banner_header_only"] == HEADER_WORDS
    assert POSSIBLE_SHORT["banner_header_only"] == "header version only"
    assert "banner_header_only" in REASON_ORDER
    row = {"device": "192.0.2.10", "port": 80, "cve": PHP_KEV, "confidence": "banner",
           "status": "possible, version banner only", "kev": True, "cvss": 9.8,
           "disclosed_in": "http-header"}
    assert reason_of(row) == "banner_header_only"
    assert label(row) == "header version only, possible"


def test_the_console_carries_the_same_words():
    catalog = (UI / "catalog.js").read_text()
    assert f"banner_header_only: '{HEADER_WORDS}'" in catalog
    assert "banner_header_only: 'header version only'" in catalog
    assert "row.disclosed_in === 'http-header'" in catalog
