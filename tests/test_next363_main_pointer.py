"""NEXT 363 (pen, 2 Dec, in place of 414): the main report points to the annex's per-web-service table. One line in "Your
network" beside the open-services pointer: how many web services answered and that Appendix C lists each with its URL,
status, server, technology and page title. The main report itself shows no URL, title or other host text. Made-up hosts
on 192.0.2.x only."""
import re

from scanengine import report
from scanengine.report import build_context, render_main
from scanengine.run import StageState
from test_next363_web_table import _row, _with_http
from test_report_context import NOW
from test_report_render import site  # noqa: F401  (fixture)

POINTER = re.compile(r'<p class="note" id="web-services-pointer">(.*?)</p>', re.S)


def _network(html: str) -> str:
    return html.split('id="network"', 1)[1].split("</section>", 1)[0]


def test_the_network_page_points_to_appendix_c_with_the_count(tmp_path, site):
    rows = [_row(), _row(443, "https://192.0.2.5:443", 403, "Denied <b>", "Apache")]
    run, _ = _with_http(tmp_path, {"192.0.2.5": rows})
    m = POINTER.search(_network(render_main(build_context(run, site, NOW))))
    assert m, "no pointer to the web-service table"
    text = " ".join(m.group(1).split())
    assert text == ("2 web services answered; each is listed, with its URL, status, server, technology and page title, "
                    "in Appendix C of the annex.")


def test_one_service_reads_singular(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()]})
    text = " ".join(POINTER.search(render_main(build_context(run, site, NOW))).group(1).split())
    assert text.startswith("1 web service answered; it is listed, with its URL,")


def test_the_count_includes_the_rows_past_the_annex_cap(tmp_path, site):
    n = report.WEB_TABLE_CAP + 3
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(8000 + i, f"http://192.0.2.5:{8000 + i}") for i in range(n)]})
    text = POINTER.search(render_main(build_context(run, site, NOW))).group(1)
    assert text.startswith(f"{n} web services answered;") and "the first" in text


def test_no_rows_no_pointer_and_no_host_text_on_the_main_report(tmp_path, site):
    run, _ = _with_http(tmp_path, {}, web=StageState(state="done"), httpx=True)
    assert 'id="web-services-pointer"' not in render_main(build_context(run, site, NOW))
    run2, _ = _with_http(tmp_path / "b", {"192.0.2.5": [_row(title="Secret Title", webserver="SrvX", tech=("TechY",))]})
    html = render_main(build_context(run2, site, NOW))
    assert "Secret Title" not in html and "SrvX" not in html and "TechY" not in html and "http://192.0.2.5:80" not in html


def test_a_partial_web_stage_says_so_on_the_pointer(tmp_path, site):
    """Product r0 nit 3: the annex's partial caveat is repeated on the main line."""
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()]}, web=StageState(state="partial"))
    text = " ".join(POINTER.search(render_main(build_context(run, site, NOW))).group(1).split())
    assert text.endswith("in Appendix C of the annex (the web step was partial: some hosts it asked were not checked).")
