"""NEXT 374 (354 READY N4 + 354 r2 review F1): when the run's knowledge base was loaded without a CISA known-exploited
list (report_plan.kev_list_missing), no client text may read a KEV answer of "no" or 0 for a CVE: it was not checked.
- report-main.html: the worst CVE's "not in KEV" and the CVE table's "no" cell
- report-annex.html: the KEV "no" cells of the by-device, by-product, by-CVE and per-host tables, and the
  unverified appendix's "none"
- report_vulns.summary_point: '({kev} known-exploited match/matches)' in the management summary
- app/templates/host.html: the device page's Known exploited "no" cells
- cli.cves_csv: the export's kev column
With the list loaded every place keeps its yes/no and its count. Addresses RFC 5737."""
import csv
import io
import json
import re
from types import SimpleNamespace

import pytest

import test_report_context as trc
from test_console_tiers import _get, _words, cve_rows, host_url
from app import web_hosts
from scanengine import cli, report_vulns
from scanengine.report import build_context, render_annex, render_main
from scanengine.report_vulns import summary_point, vulns_context
from scanengine.run import StageState
from scanengine.site import load_site
from scanengine.vulnkb.model import UNVERIFIED

DEV = "192.0.2.20"
NO_LIST = {"line": "NVD 2026-11-30", "nvd": "2026-11-30"}             # loaded, no CISA list
WITH_LIST = {"line": "NVD 2026-11-30, KEV 2026-11-30", "nvd": "2026-11-30", "kev": "2026-11-30"}
NOT_CHECKED = "not checked"


def _row(cve, cvss, kev=False):
    return {"device": DEV, "port": 80, "cve": cve, "cvss": cvss, "kev": kev, "epss": 0.2,
            "confidence": "distro", "status": "vulnerable", "source": "oval"}


ROWS = [_row("CVE-2026-3001", 9.8), _row("CVE-2026-3002", 5.0)]


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _ctx(tmp_path, site, kb, rows=ROWS):
    doc = {"vulns": rows, "ruled_out": [], **({"knowledge_base": kb} if kb is not None else {})}
    return build_context(trc.plant(tmp_path, artefacts=trc.run_files({"vulns.json": doc}),
                                   stages={**trc.STAGES, "vulns": StageState(state="done")}), site, trc.NOW)


def _cve_point(ctx):
    point, = [p for p in ctx["summary_points"] if "matched on" in p]
    return point


# --- the management summary point --------------------------------------------------------------

def test_the_summary_point_says_not_checked_never_zero_without_the_list(tmp_path, site):
    point = _cve_point(_ctx(tmp_path, site, NO_LIST))
    assert "0 known-exploited" not in point and f"({report_vulns.KEV_NOT_CHECKED_LINE})" in point   # NEXT 379: the one sentence


@pytest.mark.parametrize("kb", [WITH_LIST, None])     # None: an older vulns.json with no knowledge_base key
def test_the_summary_point_keeps_its_count_when_the_list_was_loaded_or_not_recorded(tmp_path, site, kb):
    assert "(0 known-exploited matches)" in _cve_point(_ctx(tmp_path, site, kb))


def test_summary_point_reads_the_contexts_flag():
    v = vulns_context(ROWS, [], stage=None, kev_unlisted=True)
    assert v["kev_unlisted"] is True and "not checked" in summary_point(v)
    assert vulns_context(ROWS, [], stage=None)["kev_unlisted"] is False


# --- the report's CVE page ---------------------------------------------------------------------

def _cve_page(html):
    start = html.index("Worst CVE")
    return html[start:html.index("</table>", start)]


def test_the_worst_cve_and_the_table_say_not_checked_without_the_list(tmp_path, site):
    page = _cve_page(render_main(_ctx(tmp_path, site, NO_LIST)))
    assert "not in KEV" not in page and "known-exploited not checked" in page
    assert '<span class="mut">no</span>' not in page and page.count(f'<span class="mut">{NOT_CHECKED}</span>') == 2


def test_the_worst_cve_and_the_table_keep_not_in_kev_and_no_with_the_list(tmp_path, site):
    page = _cve_page(render_main(_ctx(tmp_path, site, WITH_LIST)))
    assert "not in KEV" in page and page.count('<span class="mut">no</span>') == 2 and NOT_CHECKED not in page


@pytest.mark.parametrize("kb, want", [(NO_LIST, NOT_CHECKED), (WITH_LIST, "no")])
def test_the_annex_kev_cells(tmp_path, site, kb, want):
    html = render_annex(_ctx(tmp_path, site, kb))
    cvetables = html[html.index("CVEs matched from the local vulnerability knowledge base"):]
    cells = set(re.findall(r"<td[^>]*>(yes|no|not checked)</td>", cvetables))
    assert cells == {want}


# the version banner alone, no distro data: Appendix H lists it apart (review 3d6a8a65 MUST-1)
UNVERIFIED_ROW = {**_row("CVE-2026-3003", 7.5), "confidence": "banner", "status": UNVERIFIED, "source": "nvd"}


@pytest.mark.parametrize("kb, want", [(NO_LIST, NOT_CHECKED), (WITH_LIST, "none")])
def test_the_unverified_appendix_kev_cell(tmp_path, site, kb, want):
    html = render_annex(_ctx(tmp_path, site, kb, rows=[*ROWS, UNVERIFIED_ROW]))
    appendix = html[html.index('id="annex-h"'):]
    appendix = appendix[:appendix.index("</table>")]
    assert "CVE-2026-3003" in appendix
    cells = re.findall(r"<td>(none|not checked|no)</td>", appendix)
    assert cells == [want]


# --- the console's device page -----------------------------------------------------------------

def _doc(kb):
    return {"vulns": [{**_row("CVE-2026-2002", 4.0), "device": "192.0.2.20"}], "ruled_out": [], "knowledge_base": kb}


def test_the_device_page_cells_say_not_checked_without_the_list(tmp_path, monkeypatch):
    body = _get(tmp_path, monkeypatch, host_url("192.0.2.20"), doc=_doc(NO_LIST)).text
    (_tier, _cve, row), = cve_rows(body)
    assert NOT_CHECKED in _words(row) and " no " not in f" {_words(row)} "


def test_the_device_page_cells_keep_no_with_the_list(tmp_path, monkeypatch):
    body = _get(tmp_path, monkeypatch, host_url("192.0.2.20"), doc=_doc(WITH_LIST)).text
    (_tier, _cve, row), = cve_rows(body)
    assert " no " in f" {_words(row)} " and NOT_CHECKED not in _words(row)


def test_the_cves_panel_carries_the_flag(tmp_path):
    (tmp_path / "vulns.json").write_text(json.dumps(_doc(NO_LIST)))
    panel = web_hosts._cves(SimpleNamespace(dir=tmp_path), "192.0.2.20", "all", "/h")
    assert panel["kev_unlisted"] is True


# --- the CSV export ----------------------------------------------------------------------------

@pytest.mark.parametrize("kb, want", [(NO_LIST, NOT_CHECKED), (WITH_LIST, "no"), (None, "no")])
def test_the_csv_kev_column(tmp_path, kb, want):
    doc = {"vulns": ROWS, "ruled_out": [], **({"knowledge_base": kb} if kb is not None else {})}
    (tmp_path / "vulns.json").write_text(json.dumps(doc))
    text, err = cli.cves_csv(tmp_path)
    assert err is None
    rows = list(csv.DictReader(io.StringIO(text)))
    assert rows and {r["kev"] for r in rows} == {want}
