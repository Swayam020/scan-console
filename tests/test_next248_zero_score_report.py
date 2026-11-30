"""NEXT 248 (pen 30 Nov): the PDF says "CVSS 0.0: no impact rated" for a 0.0 row, as the console does; a null score stays
"CVSS unknown" (its existing report word); the bands and their count columns are unchanged (0.0 stays in the grey bucket)."""
import re

import pytest

import test_report_context as trc
from test_report_appendix_h import _row, _web01, cells
from scanengine.report import render_html
from scanengine.report_vulns import ZERO_LABEL, band, cvss_label, vulns_context
from scanengine.site import load_site


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def test_the_label_of_0_0_against_a_missing_score():
    assert ZERO_LABEL == "CVSS 0.0: no impact rated"
    assert [cvss_label(c) for c in (0.0, 0, None, 7.5)] == [ZERO_LABEL, ZERO_LABEL, "CVSS unknown", "7.5"]
    assert band(0.0) == band(None) == "unknown"                                   # no new band


def test_the_pdf_rows_and_the_worst_cve_card_say_it(tmp_path, site):
    zero = _row("192.0.2.20", 80, "CVE-2099-0482", 0.0, kev=True, status="vulnerable", confidence="distro")
    none = _row("192.0.2.20", 80, "CVE-2099-0483", None, status="vulnerable", confidence="distro")
    v = vulns_context([zero, none], [_web01()], stage=None)
    assert v["cards"]["worst_cve"]["cve"] == "CVE-2099-0482" and v["cards"]["worst_cve"]["cvss_text"] == ZERO_LABEL
    ctx = trc.build_ctx(tmp_path, site)
    ctx["vulns"] = v
    html = render_html(ctx)
    card = re.search(r'<p class="k">Worst CVE</p>.*?</div>', html, re.S).group(0)
    assert ZERO_LABEL in card and "known exploited (KEV)" in card
    assert ZERO_LABEL in cells(html, "<td>CVE-2099-0482</td><td>Apache")       # the CVE table: each row its own label
    assert "CVSS unknown" in cells(html, "<td>CVE-2099-0483</td><td>Apache")
    assert "CVSS 0.0 ·" not in html and ">0.0<" not in html
    assert "<b>CVSS 0.0: no impact rated</b> means" in html                     # the section's key says what it means


def test_a_missing_score_stays_cvss_unknown(tmp_path, site):
    none = _row("192.0.2.20", 80, "CVE-2099-0483", None, status="vulnerable", confidence="distro")
    v = vulns_context([none], [_web01()], stage=None)
    assert v["cards"]["worst_cve"]["cvss_text"] == "CVSS unknown"
    ctx = trc.build_ctx(tmp_path, site)
    ctx["vulns"] = v
    html = render_html(ctx)
    assert ZERO_LABEL not in html.replace("<b>CVSS 0.0: no impact rated</b> means", "")
