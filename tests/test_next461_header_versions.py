"""NEXT 461 Fix A (461-DESIGN-3D; review 461-R1-3D fixes): the product versions an HTTP response
already discloses (the Server header's `webserver`, the tech detect's `tech` — httpx reads both, no
new probe) join the vulns KB lookup as banner-only rows: "version seen in the web server's response,
exploitability not proven", the KEV flag from the KB. No new tier (VULN-ACCURACY-29N: banner
evidence stays possible, never counted). A row names the product it saw (`disclosed_as`, e.g.
"PHP 8.4.26"), so two header products on one port are two named groups and an nmap product name
never labels a header row. Synthetic only: RFC 5737 addresses, invented CVE ids, a made-up KB
(tests/vuln_fixture.build_store)."""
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
TEMPLATES = REPO / "scanengine" / "templates"
PHP_KEV, PHP_PLAIN = "CVE-0000-4610", "CVE-0000-4611"     # invented, as the fixture's own ids
NGINX_CVE = "CVE-0000-4612"
HEADER_WORDS = "version seen in the web server's response, exploitability not proven"
HEADER_DEFINITION = ("a match on a product version the web server announced in its response "
                     "(a header, or a page it served)")


def _cpe(cve: str, vp: str) -> CpeMatch:
    return CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                    parent_operator=None, criteria=f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*:*",
                    vulnerable=True, version_end_including="99.0")


def kb_with_php(path: Path) -> Path:
    """The fixture's KB plus two PHP 8.4.26 CVEs (one KEV) and one nginx CVE: the missed shape."""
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
def test_a_server_header_is_read_with_a_full_version_and_names_its_product():
    got = header_versions("Apache/2.4.52 (Ubuntu)", [])
    assert [(p.vendor, p.product, p.version) for p in got] == [("apache", "http_server", "2.4.52")]
    assert got[0].banner == "Apache/2.4.52 (Ubuntu)"   # the raw text, so a distro token still shows
    assert got[0].disclosed_as == "Apache 2.4.52"      # what the row/client reads


def test_the_tech_entry_reads_x_powered_by_php():
    # MINOR-3: the KB files PHP under php:php and (old releases) php_group:php; both are looked up
    got = header_versions("", ["PHP:8.4.26"])
    assert [(p.vendor, p.product, p.version) for p in got] == [
        ("php", "php", "8.4.26"), ("php_group", "php", "8.4.26")]
    assert {p.disclosed_as for p in got} == {"PHP 8.4.26"}


def test_nginx_is_looked_up_under_every_real_nvd_name():
    # the KB files nginx under nginx:nginx, f5:nginx and f5:nginx_open_source (review r1 MINOR-1)
    got = header_versions("nginx/1.18.0", [])
    assert [(p.vendor, p.product) for p in got] == [
        ("nginx", "nginx"), ("f5", "nginx"), ("f5", "nginx_open_source")]
    assert {p.disclosed_as for p in got} == {"nginx 1.18.0"}


def test_every_product_token_in_a_server_header_is_read():
    # MINOR-4: the Server header may name several products; the PHP is not dropped
    got = header_versions("Apache/2.4.6 (CentOS) PHP/5.4.16 OpenSSL/1.0.2k-fips", [])
    assert [(p.vendor, p.product, p.version) for p in got] == [
        ("apache", "http_server", "2.4.6"), ("php", "php", "5.4.16"),
        ("php_group", "php", "5.4.16")]


def test_only_a_full_version_is_looked_up():
    assert header_versions("nginx/1.18", []) == []
    assert header_versions("", ["PHP:8.4"]) == []
    assert header_versions("Microsoft-IIS/10.0", []) == []      # two parts and not in the table
    assert header_versions("", ["PHP:8.4.26 or later"]) == []   # not one exact version


def test_a_range_word_after_a_server_version_gives_no_lookup():
    # NIT-1: the tech form already refuses it; the Server form must too
    assert header_versions("PHP/8.4.26 or later", []) == []
    assert header_versions("PHP/8.4.26 or earlier", []) == []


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
    assert kev["disclosed_as"] == "PHP 8.4.26"      # MUST-1: the row says what it saw
    assert kev["cvss"] == 9.8                       # context only, never a tier
    assert res.counts["services_from_headers"] == 2  # two header products (php, nginx), not their vendor pairs
    vctx = vulns_context(rows, devices, None)
    assert vctx["possible_by_reason"]["banner_header_only"] == 3
    groups = vctx["appendix_unverified"]["rows"]
    assert groups[0]["kev"] == [PHP_KEV] and groups[1]["kev"] == []      # the KEV group leads
    assert groups[0]["product"] == "PHP 8.4.26" and groups[1]["product"] == "nginx 1.18.0"
    assert groups[0]["reason"] == POSSIBLE_REASONS["banner_header_only"]
    assert "1 of them known exploited: check those first" in summary_point(vctx)


# -- MUST-1: a header row names its own product -----------------------------------------------------
def test_two_header_products_on_one_port_are_two_named_groups(tmp_path):
    _run, devices, _res, rows = run_with(
        tmp_path, {"192.0.2.20": [vport(80, "http", "", "", [])]},
        [hx("192.0.2.20", 80, webserver="nginx/1.18.0", tech=("PHP:8.4.26",))])
    vctx = vulns_context(rows, devices, None)
    groups = [g for g in vctx["appendix_unverified"]["rows"]
              if g["reason"] == POSSIBLE_REASONS["banner_header_only"]]
    assert {g["product"] for g in groups} == {"PHP 8.4.26", "nginx 1.18.0"}
    assert {g["product"]: g["count"] for g in groups} == {"PHP 8.4.26": 2, "nginx 1.18.0": 1}


def test_a_header_row_never_takes_the_nmap_product_name(tmp_path):
    nmap = [vport(80, "http", "Apache httpd", "2.4.52", ["cpe:/a:apache:http_server:2.4.52"])]
    _run, devices, _res, rows = run_with(
        tmp_path, {"192.0.2.19": nmap},
        [hx("192.0.2.19", 80, webserver="Apache/2.4.52", tech=("PHP:8.4.26",))])
    vctx = vulns_context(rows, devices, None)
    groups = vctx["appendix_unverified"]["rows"]
    head = [g for g in groups if g["reason"] == POSSIBLE_REASONS["banner_header_only"]]
    assert len(head) == 1 and head[0]["product"] == "PHP 8.4.26"
    apache = [g for g in groups if g["reason"] == POSSIBLE_REASONS["banner_only"]]
    # nmap's own row keeps its name; the header row's name never appears on it
    assert apache and apache[0]["product"].startswith("Apache httpd")
    assert "PHP 8.4.26" not in apache[0]["product"]
    # review r1 NIT-2: the Appendix I service lines name the same two products apart too
    services = vctx["hosts"]["rows"][0]["services"]
    assert [(s["port"], s["product"]) for s in services] == [
        (80, "Apache httpd 2.4.52"), (80, "PHP 8.4.26")]
    assert "CVE-0000-0301" in next(s for s in services
                                   if s["product"] == "Apache httpd 2.4.52")["possible"]["cves"]


def _port_device(ip="192.0.2.21"):
    return {"id": ip, "names": {},
            "ports": [{"port": 80, "proto": "tcp", "service": "http",
                       "product": "Apache httpd 2.4.52", "version": "2.4.52", "cpes": []}]}


APACHE_CONFIRMED = {"device": "192.0.2.21", "port": 80, "cve": "CVE-0000-0301",
                    "source": "oval", "confidence": "distro", "cvss": 6.1, "kev": False,
                    "epss": None, "status": "vulnerable", "nuclei_hint": False,
                    "cvss_version": "3.1"}
PHP_HEADER_POSSIBLE = {"device": "192.0.2.21", "port": 80, "cve": PHP_KEV,
                       "source": "nvd", "confidence": "banner", "cvss": 9.8, "kev": True,
                       "epss": None, "status": "possible, version banner only",
                       "nuclei_hint": False, "disclosed_in": "http-header",
                       "disclosed_as": "PHP 8.4.26"}


def test_one_port_with_two_products_is_two_service_lines_in_any_row_order():
    # MUST-2: the per-port service is keyed on (port, product), never on the first row's product
    for order in ((PHP_HEADER_POSSIBLE, APACHE_CONFIRMED), (APACHE_CONFIRMED, PHP_HEADER_POSSIBLE)):
        vctx = vulns_context(list(order), [_port_device()], None, ruled_out=[])
        services = vctx["hosts"]["rows"][0]["services"]
        assert [(s["port"], s["product"]) for s in services] == [
            (80, "Apache httpd 2.4.52"), (80, "PHP 8.4.26")]
        by_product = {s["product"]: s for s in services}
        assert [r["cve"] for r in by_product["Apache httpd 2.4.52"]["rows"]] == ["CVE-0000-0301"]
        assert by_product["PHP 8.4.26"]["possible"]["cves"] == [PHP_KEV]


def test_the_console_drawer_names_the_disclosed_product():
    # review r1 MUST-1: one shared helper (model.js rowProduct) names it, and the drawer uses it
    model = (UI / "model.js").read_text()
    assert "row.disclosed_in === 'http-header'" in model and "row.disclosed_as" in model
    assert "const productOf = (v, row) => model.rowProduct(row, portOf(v, row.port), 'text');" in (UI / "frame.js").read_text()


# -- duplicates: nmap wins on the same (device, port, vendor:product) --------------------------------
def test_nmap_seen_version_wins_and_the_header_adds_no_duplicate(tmp_path):
    nmap = [vport(80, "http", "Apache httpd", "2.4.52", ["cpe:/a:apache:http_server:2.4.52"])]
    _run, _devices, res, rows = run_with(
        tmp_path, {"192.0.2.16": nmap}, [hx("192.0.2.16", 80, webserver="Apache/2.4.52")])
    mine = [r for r in rows if r["device"] == "192.0.2.16" and r["cve"] == "CVE-0000-0301"]
    assert len(mine) == 1 and "disclosed_in" not in mine[0]     # nmap's row, not the header's
    assert "services_from_headers" not in res.counts            # only when non-zero (httpx_rows_dropped)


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
    _run, _devices, _res, rows = run_with(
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
def test_the_response_reason_is_the_one_sentence_everywhere():
    assert POSSIBLE_REASONS["banner_header_only"] == HEADER_WORDS
    assert POSSIBLE_SHORT["banner_header_only"] == "response version only"
    assert "banner_header_only" in REASON_ORDER
    row = {"device": "192.0.2.10", "port": 80, "cve": PHP_KEV, "confidence": "banner",
           "status": "possible, version banner only", "kev": True, "cvss": 9.8,
           "disclosed_in": "http-header"}
    assert reason_of(row) == "banner_header_only"
    assert label(row) == "response version only, possible"


def test_the_console_carries_the_same_words():
    catalog = (UI / "catalog.js").read_text().replace("\\'", "'")
    assert f"banner_header_only: '{HEADER_WORDS}'" in catalog
    assert "banner_header_only: 'response version only'" in catalog
    assert "row.disclosed_in === 'http-header'" in catalog


def test_the_report_legends_define_the_new_reason():
    # MUST-2: both legends in both report templates carry the fifth reason and its definition
    for name in ("report-main.html", "report-annex.html"):
        text = (TEMPLATES / name).read_text()
        assert "version seen in the web server's response</b>" in text, name
        assert HEADER_DEFINITION in text, name
