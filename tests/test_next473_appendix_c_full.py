"""NEXT 473 (469 product nit 7): Appendix C lists every web service, no cap. The pen's first cost check on 3 Dec
measured a made-up site with 2000 web services: render_annex median 8.5 ms with the old 200-row cap, 35.2 ms with
every row (4.15x; repeat 7.8 -> 34.4 ms, 4.43x), annex HTML 843 KB -> 1.15 MB. The pen then overruled the brief's
3x rule (absolute cost is what matters: 35 ms is negligible beside a scan) and, with ruling 469-COST-3D, keeps the
annex the full technical record, so the cap is lifted. The lift is Appendix C's alone: the main pages keep their own
caps (the vuln tables' TABLE_CAP here). Made-up hosts on 192.0.2.x only."""
import test_report_context as trc
from scanengine import report_vulns
from scanengine.report import build_context, render_annex, render_main
from test_next363_web_table import _row, _with_http
from test_report_context import NOW
from test_report_render import annex_part, site  # noqa: F401  (fixture)
from test_report_tiers import SSH, _row as vuln_row, _v


def test_two_thousand_services_are_all_listed_in_the_annex(tmp_path, site):
    n = 2000
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(8000 + i, f"http://192.0.2.5:{8000 + i}") for i in range(n)]})
    ctx = build_context(run, site, NOW)
    ws = ctx["appendix_web_services"]
    assert len(ws["rows"]) == n and "more" not in ws
    page = annex_part(render_annex(ctx), "C")
    assert page.count("http://192.0.2.5:") == n
    assert f"http://192.0.2.5:{8000 + n - 1}" in page       # the last row, the one the old cap left out
    assert "not listed" not in page


def test_the_main_page_says_every_service_is_listed(tmp_path, site):
    n = 2000
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(8000 + i, f"http://192.0.2.5:{8000 + i}") for i in range(n)]})
    html = render_main(build_context(run, site, NOW))
    assert (f"{n} web services answered; each is listed, with its URL, status, server, technology and page title, "
            "in Appendix C of the annex.") in html
    assert "the first" not in html and "http://192.0.2.5:" not in html      # the count only, never a host's own text


def test_the_main_pages_keep_their_own_caps():
    """The lift is Appendix C's alone: the vuln tables' main-page cap is untouched (the 469 'main caps kept' rule)."""
    rows, devices = [], []
    for n in range(report_vulns.TABLE_CAP + 1):
        ip = f"192.0.2.{n + 1}"
        devices.append(trc.device(ip, ports=[trc.port(22, product=SSH)]))
        rows.append(vuln_row(ip, 22, f"CVE-2026-6{n:03d}", 5.0, confidence="distro"))
    v = _v(rows, devices)
    assert len(v["hosts"]["rows"]) == report_vulns.TABLE_CAP and v["hosts"]["more"] == 1
