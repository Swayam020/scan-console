"""NEXT 461 Fix A, review 461-R1-3D MUST-3: the console's possible-reason code, order and split run
on a header-disclosed row, in the same order as the report's (scanengine/report_vulns.reason_of),
not only pinned as text. Node, the console's own modules: catalog.js possibleWhy / possibleSort /
possibleSplit. No addresses, invented CVE-free rows only."""
import json

from test_uip_a3_one_stop_source_node import UI, _node

from scanengine.report_vulns import POSSIBLE_REASONS


def _js(src):
    return _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n"
                 "(async () => {\n" + src + "\n})();")


def test_a_header_kev_row_is_the_header_reason_and_leads_the_sort():
    out = _js(f"""const c = await import({json.dumps((UI / 'catalog.js').as_uri())});
const kev = {{ status: 'possible, version banner only', disclosed_in: 'http-header', kev: true }};
const plain = {{ status: 'possible, version banner only', kev: false }};
console.log(JSON.stringify({{
  why: c.possibleWhy(kev),
  words: c.POSSIBLE_WHY[c.possibleWhy(kev)],
  sorted: c.possibleSort([plain, kev]).map((r) => c.possibleWhy(r)),
  split: c.possibleSplit([kev]),
}}));""")
    assert out["why"] == "banner_header_only"
    assert out["words"] == POSSIBLE_REASONS["banner_header_only"]      # the report's own sentence
    assert out["sorted"][0] == "banner_header_only"                    # KEV first
    assert out["split"] == "1 response version only"


def test_a_header_row_the_distro_layer_set_aside_reads_unverified():
    # reason_of's order: an unverified (distro-named) row is unverified whatever disclosed it
    out = _js(f"""const c = await import({json.dumps((UI / 'catalog.js').as_uri())});
console.log(JSON.stringify(c.possibleWhy({{
  status: 'distro-patched, unverified', disclosed_in: 'http-header', kev: false }})));""")
    assert out == "unverified"


def test_the_possible_list_names_the_disclosed_product_and_the_port_product():
    # review r1 MUST-1: the Possible tab's collect() must name PHP 8.4.26 for the header row and
    # Apache for the port's own row, one port holding both
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
const v = await import({json.dumps((UI / 'pages' / 'vulns.js').as_uri())});
const rows = [
  {{ cve: 'CVE-0000-4610', device: '192.0.2.10', port: 80, cvss: 9.8, kev: true,
     status: 'possible, version banner only', confidence: 'banner',
     disclosed_in: 'http-header', disclosed_as: 'PHP 8.4.26' }},
  {{ cve: 'CVE-0000-0301', device: '192.0.2.10', port: 80, cvss: 6.1, kev: false,
     status: 'vulnerable', confidence: 'distro' }},
];
const device = {{ id: '192.0.2.10', names: {{}}, ports: [{{ port: 80, product: 'Apache httpd 2.4.52', version: '2.4.52', service: 'http' }}] }};
const feed = {{ device: (id) => (id === '192.0.2.10' ? device : null),
  state: {{ vulns: rows, headline: rows.filter((r) => ['confirmed', 'likely'].includes(m.tierOf(r))) }} }};
const d = v.collect(feed, m);
console.log(JSON.stringify({{ possible: d.possible.map((x) => ({{
  where: [...x.where], prods: [...x.prods], short: [...x.short], names: [...x.names] }})),
  prods: d.prods }}));""")
    assert out["possible"] == [{"where": ["PHP 8.4.26"], "prods": ["PHP 8.4.26"],
                                "short": ["PHP 8.4.26"], "names": ["PHP 8.4.26"]}]
    assert out["prods"] == [["Apache httpd 2.4.52", 1]]      # the port's own product, as prodName shows it


def test_every_product_name_a_row_shows_goes_through_the_one_helper():
    vulns = (UI / "pages" / "vulns.js").read_text()
    assert vulns.count("model.rowProduct(") == 4          # productOf, prodName, shortOf, nameOfP
    assert "productText(p)" not in vulns and "shortProduct(p)" not in vulns
    frame = (UI / "frame.js").read_text()
    assert frame.count("model.rowProduct(") == 4          # productOf, cveFixLines name, devTable, prods
