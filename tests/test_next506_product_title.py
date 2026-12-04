"""NEXT 506 (4 Dec scan check D3): the Fix-first plan title and the report's top-product card showed the
whole nmap banner, product + version twice ("OpenSSH 9.6p1 Ubuntu 3ubuntu13.15 Ubuntu Linux; protocol 2.0
9.6p1 Ubuntu 3ubuntu13.15: 15 known vulnerabilities"). Titles show product + version once; the package
string stays in the technical annex. Made-up data only (RFC 5737 addresses, invented CVE ids)."""
import json

from test_l98_js_modules_parse import needs_node
from test_uip_a3_one_stop_source_node import UI, _node

from scanengine import report_plan, report_vulns

PRODUCT = "OpenSSH 9.6p1 Ubuntu 3ubuntu13.15 Ubuntu Linux; protocol 2.0"
VERSION = "9.6p1 Ubuntu 3ubuntu13.15"
SHORT = "OpenSSH 9.6p1"


def _device():
    return {"id": "192.0.2.20", "ips": ["192.0.2.20"],
            "names": {"netbios": "SRV01", "rdp": None, "tls": []},
            "ports": [{"port": 22, "proto": "tcp", "service": "ssh",
                       "product": PRODUCT, "version": VERSION}]}


def _rows(n=15):
    return [{"device": "192.0.2.20", "port": 22, "cve": f"CVE-2026-{i:04d}", "cvss": 7.5,
             "confidence": "distro", "status": "vulnerable", "kev": False, "epss": 0.1}
            for i in range(1, n + 1)]


def test_plan_title_shows_product_and_version_once():
    plan = report_plan.build_plan([_device()], [], _rows())
    [it] = [i for i in plan.items if i.kind == "vuln"]
    assert it.title == f"{SHORT}: 15 known vulnerabilities"
    assert PRODUCT not in it.title and VERSION not in it.title
    assert it.key == f"v:{PRODUCT} {VERSION}"          # the grouping/fix target is unchanged (Python twin)
    assert it.prods == [SHORT]


def test_top_product_card_is_short_and_the_annex_tables_keep_the_package_string():
    ctx = report_vulns.vulns_context(_rows(), [_device()], None)
    assert ctx["cards"]["top_product"] == {"product": SHORT, "devices": 1, "cves": 15}
    # the annex is where the full package string stays
    assert ctx["by_product"]["rows"][0]["product"] == PRODUCT
    assert ctx["by_device"]["rows"][0]["product"] == PRODUCT
    assert ctx["by_cve"]["rows"][0]["products"] == [PRODUCT]
    assert ctx["by_cve"]["rows"][0]["products_short"] == [SHORT]


def test_main_report_titles_are_short_and_the_annex_keeps_the_raw_product(tmp_path):
    import test_report_context as trc
    from scanengine import report
    from scanengine.run import StageState
    from scanengine.site import load_site

    trc.make_site(tmp_path)
    site = load_site(trc.SITE, root=tmp_path)
    artefacts = dict(trc.FULL)
    artefacts["inventory.json"] = [_device()]
    artefacts["vulns.json"] = {"vulns": _rows(), "ruled_out": [],
                               "knowledge_base": {"line": "NVD 2026-11-30, KEV 2026-11-30",
                                                  "nvd": "2026-11-30", "kev": "2026-11-30"}}
    run_dir = trc.plant(tmp_path, artefacts=artefacts,
                        stages={**trc.STAGES, "vulns": StageState(state="done")})
    ctx = report.build_context(run_dir, site, trc.NOW)
    main = report.render_main(ctx)
    annex = report.render_annex(ctx)
    assert f"{SHORT}: 15 known vulnerabilities" in main
    # the title is short; the raw banner survives only in the internal data-key attribute, not as a title
    assert f"{PRODUCT} {VERSION}: 15 known vulnerabilities" not in main
    assert f'<div class="t">{SHORT}: 15 known vulnerabilities</div>' in main
    assert f"{SHORT}: 15 known vulnerabilities on 1 device (SRV01)" in ctx["summary_points"]
    assert PRODUCT in annex                       # the package string is in the annex


@needs_node
def test_console_plan_and_top_products_are_short():
    rows = _rows()
    dev = _device()
    src = """globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
(async () => {
const m = await import(%s);
const { buildPlan } = await import(%s);
const v = await import(%s);
const dev = %s;
const rows = %s;
const feed = { state: { findings: [], headline: rows, vulns: rows },
  device: (id) => (id === dev.id ? dev : null) };
const items = buildPlan(feed, m);
const d = v.collect(feed, m);
console.log(JSON.stringify({ title: items[0].title, key: items[0].key, prods: d.prods }));
})();""" % (json.dumps((UI / "model.js").as_uri()), json.dumps((UI / "pages" / "plan.js").as_uri()),
            json.dumps((UI / "pages" / "vulns.js").as_uri()), json.dumps(dev), json.dumps(rows))
    out = _node(src)
    assert out["title"] == f"{SHORT}: 15 known vulnerabilities"
    # productText dedupes the version already inside the banner: the key is unchanged from before NEXT 506
    assert out["key"] == f"v:{PRODUCT}"
    assert out["prods"] == [[SHORT, 15]]


def test_input_shapes_match_the_console_helpers():
    """productName/shortProduct read the real shapes: absent keys, None, empty, a product that
    already names its version, a version only, extra whitespace, underscores, and a service name."""
    cases = [
        ({}, ("", "")),
        ({"product": None, "version": None}, ("", "")),
        ({"product": "", "version": "", "service": "ssh"}, ("ssh", "ssh")),
        ({"product": "OpenSSH 8.7 protocol 2.0", "version": "8.7", "service": "ssh"},
         ("OpenSSH", "OpenSSH 8.7")),
        ({"product": "OpenSSH for_Windows_9.5 protocol 2.0", "version": "for_Windows_9.5"},
         ("OpenSSH", "OpenSSH for_Windows_9.5")),
        ({"product": "", "version": "1.2.3"}, ("", "1.2.3")),
        ({"product": "  nginx  ", "version": " 1.18.0 "}, ("nginx", "nginx 1.18.0")),
        ({"product": "Apache httpd", "version": "2.4.52"}, ("Apache httpd", "Apache httpd 2.4.52")),
        ({"product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.1"}, ("OpenSSH", "OpenSSH 8.9p1")),
    ]
    for port, (name, short) in cases:
        assert report_vulns.product_name(port) == name, port
        assert report_vulns.short_product(port) == short, port
    # NEXT 397: a plan title never takes the scanner's service guess for a product-less port
    assert report_vulns.short_product({"product": "", "version": "", "service": "jgroups"},
                                      service=False) == ""
    assert report_vulns.short_product({"product": "", "version": "", "service": "jgroups"}) == "jgroups"