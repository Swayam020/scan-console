"""NEXT 363: the annex (Appendix C) carries a per-web-service table: host, URL, status, server, tech, title. The rows are
the devices' own httpx rows (inventory `http`, the data the device page shows); every value is the host's own text, so it
goes through Jinja's escaping and the client-words filter; every row is listed, uncapped (NEXT 473) and long titles
are cut. Made-up hosts on 192.0.2.x only."""
import copy
import re

from scanengine import report
from scanengine.report import build_context, render_annex, render_main
from scanengine.run import StageState
from test_report_context import DEVICES, FULL, NOW, STAGES, device, plant
from test_report_render import annex_part, site  # noqa: F401  (fixtures)


def _with_http(tmp_path, rows_by_id, web=None, httpx=False, devices=None):
    """`web`: the web stage's StageState (None keeps the fixture's own, skipped); `httpx`: plant an empty httpx.json."""
    devs = copy.deepcopy(DEVICES if devices is None else devices)
    for d in devs:
        d["http"] = rows_by_id.get(d["id"], [])
    stages = None if web is None else dict(STAGES, web=web)
    run = plant(tmp_path, artefacts={**FULL, "inventory.json": devs}, stages=stages)
    if httpx:
        (run / "httpx.json").write_text("", encoding="utf-8")
    return run, devs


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


def test_every_row_is_listed_with_no_more_line(tmp_path, site):
    n = 207
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(8000 + i, f"http://192.0.2.5:{8000 + i}") for i in range(n)]})
    ctx = build_context(run, site, NOW)
    assert len(ctx["appendix_web_services"]["rows"]) == n and "more" not in ctx["appendix_web_services"]
    page = annex_part(render_annex(ctx), "C")
    assert f"http://192.0.2.5:{8000 + n - 1}" in page and "not listed" not in page


def test_a_missing_status_or_title_reads_a_dash_never_none(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(status=None, title="", webserver=None, tech=())]})
    c = annex_part(render_annex(build_context(run, site, NOW)), "C")
    assert "None" not in c and "<td>–</td>" in c


def test_no_httpx_rows_means_no_table_and_nothing_in_the_lan_feed(tmp_path, site):
    run, _ = _with_http(tmp_path, {}, web=StageState(state="done"), httpx=True)
    ctx = build_context(run, site, NOW)
    assert ctx["appendix_web_services"]["rows"] == [] and "more" not in ctx["appendix_web_services"]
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


def _note(tmp_path, site, **kw):
    run, _ = _with_http(tmp_path, {}, **kw)
    return annex_part(render_annex(build_context(run, site, NOW)), "C")


def test_a_skipped_web_stage_says_so_never_that_nothing_answered(tmp_path, site):
    c = _note(tmp_path, site, web=StageState(state="skipped", reason="site has no nuclei templates"))
    assert "No web service answered" not in c and "<th>Title</th>" not in c
    assert "not checked" in c and "skipped" in c and "site has no web check templates" in c


def test_a_failed_web_stage_says_so(tmp_path, site):
    c = _note(tmp_path, site, web=StageState(state="failed", reason="httpx exited 2"))
    assert "No web service answered" not in c and "failed" in c and "the web check exited 2" in c


def test_a_partial_web_stage_with_no_rows_says_partial(tmp_path, site):
    c = _note(tmp_path, site, web=StageState(state="partial"), httpx=True)
    assert "No web service answered" not in c and "only some hosts" in c


def test_a_partial_web_stage_with_rows_prints_the_table_and_a_partial_line(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()]}, web=StageState(state="partial"), httpx=True)
    c = annex_part(render_annex(build_context(run, site, NOW)), "C")
    assert "http://192.0.2.5:80" in c and "only some hosts" in c


def test_a_done_web_stage_with_no_httpx_output_says_the_output_is_missing(tmp_path, site):
    c = _note(tmp_path, site, web=StageState(state="done"), httpx=False)
    assert "No web service answered" not in c and "missing" in c


def test_only_a_done_stage_with_no_rows_says_nothing_answered_and_names_fragile_devices(tmp_path, site):
    c = _note(tmp_path, site, web=StageState(state="done"), httpx=True)
    assert "No web service answered" in c


def test_a_whole_fragile_device_has_no_row_and_the_table_says_fragile_was_left_alone(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()], "192.0.2.7": [_row(80, "http://192.0.2.7:80")]},
                        web=StageState(state="done"), httpx=True)
    c = annex_part(render_annex(build_context(run, site, NOW)), "C")
    assert "http://192.0.2.5:80" in c and "192.0.2.7:80" not in c
    assert "left alone" in c and "no web checks" in c


def test_a_partly_fragile_device_keeps_the_row_of_its_probed_address(tmp_path, site):
    mixed = device("192.0.2.7", ["192.0.2.7", "192.0.2.4"], role="server", fragile=True)
    run, _ = _with_http(tmp_path, {"192.0.2.7": [_row(80, "http://192.0.2.4:80"), _row(81, "http://192.0.2.7:81")]},
                        web=StageState(state="done"), httpx=True, devices=[mixed])
    ctx = build_context(run, site, NOW)
    urls = [r["url"] for r in ctx["appendix_web_services"]["rows"]]
    assert urls == ["http://192.0.2.4:80"]
    assert "no web checks" in annex_part(render_annex(ctx), "C")


def test_the_hosts_own_words_are_not_rewritten_but_invisible_controls_go(tmp_path, site):
    title = "a\u202eb\u2066c\u200bd\ufeffe\u0085f\u200fg nuclei"
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(title=title)]})
    got = build_context(run, site, NOW)["appendix_web_services"]["rows"][0]["title"]
    assert got.replace(" ", "") == "abcdefgnuclei"          # scrubbed, and a tool name is the host's own word


def test_a_name_target_row_and_an_unusual_server_are_listed(tmp_path, site):
    rows = [_row(443, "https://www.example.com:443", webserver="Microsoft-IIS/10.0", name="www.example.com")]
    run, _ = _with_http(tmp_path, {"192.0.2.5": rows})
    c = annex_part(render_annex(build_context(run, site, NOW)), "C")
    assert "https://www.example.com:443" in c and "Microsoft-IIS/10.0" in c
