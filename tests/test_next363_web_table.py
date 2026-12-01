"""NEXT 363: the annex (Appendix C) carries a per-web-service table: host, URL, status, server, tech, title. The rows are
the devices' own httpx rows (inventory `http`, the data the device page shows); every value is the host's own text, so it
goes through Jinja's escaping and the client-words filter; the table is capped with an "and N more" line and long titles
are cut. Made-up hosts on 192.0.2.x only."""
import copy
import re

from scanengine import report
from scanengine.report import build_context, render_annex, render_main
from test_report_context import DEVICES, FULL, NOW, plant
from test_report_render import annex_part, site  # noqa: F401  (fixtures)


def _with_http(tmp_path, rows_by_id):
    devs = copy.deepcopy(DEVICES)
    for d in devs:
        d["http"] = rows_by_id.get(d["id"], [])
    return plant(tmp_path, artefacts={**FULL, "inventory.json": devs}), devs


def _row(port=80, url="http://192.0.2.5:80", status=200, title="Home", webserver="nginx", tech=("PHP",), **kw):
    return {"port": port, "url": url, "status": status, "title": title, "webserver": webserver, "tech": list(tech), **kw}


def test_the_annex_lists_each_web_service_with_its_six_columns(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(), _row(443, "https://192.0.2.5:443", 403, "Denied", "Apache", ("PHP", "jQuery"))]})
    page = annex_part(render_annex(build_context(run, site, NOW)), "C")
    for head in ("Host", "URL", "Status", "Server", "Technology", "Title"):
        assert f"<th>{head}</th>" in page
    assert "http://192.0.2.5:80" in page and "https://192.0.2.5:443" in page
    assert "403" in page and "Denied" in page and "Apache" in page and "PHP, jQuery" in page


def test_a_hostile_title_is_escaped_and_a_long_one_is_cut(tmp_path, site):
    evil = "<script>alert(1)</script><img src=x onerror=y>" + "A" * 500
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(title=evil, webserver="<b>x</b>", tech=("<i>t</i>",))]})
    page = render_annex(build_context(run, site, NOW))
    c = annex_part(page, "C")
    assert "<script>alert" not in page and "<img src=x" not in c and "<b>x</b>" not in c and "<i>t</i>" not in c
    assert "&lt;script&gt;" in c
    assert "A" * 200 not in c and "…" in c
    assert report.WEB_TITLE_MAX == 80


def test_the_table_is_capped_with_an_and_n_more_line(tmp_path, site):
    n = report.WEB_TABLE_CAP + 7
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(8000 + i, f"http://192.0.2.5:{8000 + i}") for i in range(n)]})
    ctx = build_context(run, site, NOW)
    assert len(ctx["appendix_web_services"]["rows"]) == report.WEB_TABLE_CAP and ctx["appendix_web_services"]["more"] == 7
    assert "and 7 more web services" in annex_part(render_annex(ctx), "C")


def test_a_missing_status_or_title_reads_a_dash_never_none(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(status=None, title="", webserver=None, tech=())]})
    c = annex_part(render_annex(build_context(run, site, NOW)), "C")
    assert "None" not in c and "<td>–</td>" in c


def test_no_httpx_rows_means_no_table_and_nothing_in_the_lan_feed(tmp_path, site):
    run, _ = _with_http(tmp_path, {})
    ctx = build_context(run, site, NOW)
    assert ctx["appendix_web_services"] == {"rows": [], "more": 0}
    c = annex_part(render_annex(ctx), "C")
    assert "<th>Title</th>" not in c and "No web service answered" in c
    from app import feedview
    assert not any("web_services" in str(v) for v in (feedview.LAN_HTTP, feedview.LAN_ROW, feedview.LAN_FINDING))


def test_the_main_report_is_unchanged_in_shape(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()]})
    assert "http://192.0.2.5:80" not in render_main(build_context(run, site, NOW))


def test_rows_sort_by_host_address_then_url(tmp_path, site):
    rows = {d["id"]: [_row(443, f"https://{d['id']}:443"), _row(80, f"http://{d['id']}:80")] for d in DEVICES}
    run, _ = _with_http(tmp_path, rows)
    got = build_context(run, site, NOW)["appendix_web_services"]["rows"]
    from scanengine.scope import ip_key
    keys = [(ip_key(r["id"]), r["url"]) for r in got]
    assert keys == sorted(keys) and len(got) >= 2
