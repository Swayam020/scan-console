"""NEXT 469 (G9-R2-3D): the technical annex is the full record.

The main report says "every vulnerability match, host by host, is in the annex" and "every
match, device by device and host by host, is in the annex". The annex's own tables were
capped like the main pages' (TABLE_CAP=25 hosts/rows, HOST_ROW_CAP=10 rows per host, APPENDIX_CAP=200
rows per appendix), so on a large site 21 of 55 known-exploited CVEs were missing from it. The pen's
ruling: lift the caps in the annex only. The main pages, the console, the feed and the export keep
their own short lists and the capped context `vulns_context` still returns for them.

These tests pin the annex side of that ruling: every host, every per-host row, every row of the three
CVE tables and every row of Appendices G, H and I prints. The two main-page sentences stay word for
word, and every CVE row of the made-up run appears somewhere in the annex.

Synthetic data only: RFC 5737 addresses (192.0.2.0/24), invented products and CVE ids.
"""
import re

import pytest

import test_report_context as trc
from scanengine.report import annex_index, render_annex, render_main
from scanengine.report_vulns import APPENDIX_CAP, HOST_ROW_CAP, TABLE_CAP, vulns_context
from scanengine.site import load_site
from scanengine.vulnkb.model import NOFIX, RULED_OUT, UNVERIFIED
from test_report_tiers_html import checked_vulns

PRODUCT = "ExampleApp 1.0"


def _row(device, cve, cvss=7.5, *, kev=False, status="vulnerable", confidence="distro", port=80):
    """One vulns.json row as scanengine.vulnkb.model writes it."""
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "epss": None,
            "confidence": confidence, "status": status, "source": "oval"}


def _device(n, product=PRODUCT):
    return trc.device(f"192.0.2.{n}", netbios=f"LAB{n:03d}", role="server",
                      ports=[trc.port(80, service="http", product=product)])


def _ruled(device, cve, fixed="1:8.9p1-1ubuntu0.9"):
    return {"device": device, "port": 80, "cve": cve, "release": "jammy", "fixed_version": fixed,
            "cvss": 9.1, "kev": False, "epss": None, "cvss_version": "3.1",
            "status": RULED_OUT, "source": "oval"}


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _annex(tmp_path, site, rows, devices, ruled_out=(), name="run"):
    """The annex the CVE section of this made-up run prints."""
    ctx = trc.build_ctx(tmp_path / name, site)
    checked_vulns(ctx)        # page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(rows, devices, stage=None, ruled_out=list(ruled_out))
    return ctx, render_annex(ctx)


def _section(page, letter):
    i = page.index(f'<section id="annex-{letter.lower()}"')
    return page[i:page.index("</section>", i)]


def _tbody_rows(part):
    body = part[part.index("<tbody>"):part.index("</tbody>")]
    return body.count("<tr")


def test_the_annex_lists_every_kev_when_the_hosts_table_caps(tmp_path, site):
    """The shape the review found: 55 known-exploited CVEs on 55 of 60 hosts (and a non-KEV CVE on
    each of the other five). The context still caps its host table at TABLE_CAP for the main pages
    and the console (25 shown, 35 more); the annex prints all 60 hosts and all 55 KEV ids."""
    devices = [_device(n) for n in range(1, 61)]
    rows = ([_row(f"192.0.2.{n}", f"CVE-2026-7{n:03d}", kev=True) for n in range(1, 56)]
            + [_row(f"192.0.2.{n}", f"CVE-2026-8{n:03d}") for n in range(56, 61)])
    ctx, page = _annex(tmp_path, site, rows, devices)
    v = ctx["vulns"]
    assert len(v["hosts"]["rows"]) == TABLE_CAP and v["hosts"]["more"] == 35, \
        "the context the main pages read still caps its host table"
    cve = _section(page, "CVE")
    assert cve.count('<div class="cve-host">') == 60
    for n in range(1, 56):
        assert f"CVE-2026-7{n:03d}" in cve, n
    assert "more hosts." not in cve


def test_the_cve_index_counts_the_host_blocks_the_annex_prints(tmp_path, site):
    devices = [_device(n) for n in range(1, 61)]
    rows = [_row(f"192.0.2.{n}", f"CVE-2026-7{n:03d}", kev=True) for n in range(1, 56)]
    ctx, page = _annex(tmp_path, site, rows, devices)
    index = {r["letter"]: r for r in annex_index(ctx)}
    assert index["CVE"]["count"] == _section(page, "CVE").count('<div class="cve-host">') == 55


def test_the_annex_per_host_view_lists_every_row_above_the_host_row_cap(tmp_path, site):
    """ONE-LIST #11's cap is a main-page/console rule too: the annex's CVEs-by-host table prints every
    confirmed and likely row, not the host's ten most important, and points at nothing it left out."""
    devices = [_device(20)]
    rows = [_row("192.0.2.20", f"CVE-2026-3{i:03d}", cvss=round(1.0 + i * 0.5, 1))
            for i in range(HOST_ROW_CAP + 5)]
    ctx, page = _annex(tmp_path, site, rows, devices)
    web = ctx["vulns"]["hosts"]["rows"][0]
    assert len([r for s in web["services"] for r in s["rows"]]) == HOST_ROW_CAP
    assert web["more"] == 5, "the context the main pages read still caps a host's rows"
    cve = _section(page, "CVE")
    block = cve[cve.index('<div class="cve-host">'):]
    block = block[:block.index("</div>")]
    for i in range(HOST_ROW_CAP + 5):
        assert f"CVE-2026-3{i:03d}" in block, i
    assert "more for this host" not in block


def test_the_annex_by_device_product_and_cve_tables_are_uncapped(tmp_path, site):
    n = TABLE_CAP + 5
    devices = [_device(i, product=f"ExampleApp {i}") for i in range(1, n + 1)]
    rows = [_row(f"192.0.2.{i}", f"CVE-2026-6{i:03d}") for i in range(1, n + 1)]
    ctx, page = _annex(tmp_path, site, rows, devices)
    for key in ("by_device", "by_product", "by_cve"):
        assert len(ctx["vulns"][key]["rows"]) == TABLE_CAP and ctx["vulns"][key]["more"] == 5, key
    cve = _section(page, "CVE")
    by_device = cve[cve.index("<h3>By device</h3>"):cve.index("<h3>By product</h3>")]
    by_product = cve[cve.index("<h3>By product</h3>"):cve.index("<h3>By CVE</h3>")]
    by_cve = cve[cve.index("<h3>By CVE</h3>"):cve.index("<h3>CVEs by host</h3>")]
    assert _tbody_rows(by_device) == n
    assert _tbody_rows(by_product) == n
    assert _tbody_rows(by_cve) == n
    for note in ("more device/port rows.", "more products.", "more CVEs."):
        assert note not in cve, note


def test_appendix_g_lists_every_no_fix_row_above_the_appendix_cap(tmp_path, site):
    n = APPENDIX_CAP + 5
    devices = [_device(i) for i in range(1, n + 1)]
    rows = [_row(f"192.0.2.{i}", f"CVE-2026-5{i:03d}", status=NOFIX) for i in range(1, n + 1)]
    ctx, page = _annex(tmp_path, site, rows, devices)
    assert len(ctx["vulns"]["appendix_nofix"]["rows"]) == APPENDIX_CAP
    assert ctx["vulns"]["appendix_nofix"]["more"] == 5
    g = _section(page, "G")
    assert _tbody_rows(g) == n
    assert "more." not in g


def test_appendix_h_lists_every_possible_group_above_the_appendix_cap(tmp_path, site):
    n = APPENDIX_CAP + 1
    devices = [_device(i) for i in range(1, n + 1)]
    rows = [_row(f"192.0.2.{i}", f"CVE-2026-4{i:03d}", status=UNVERIFIED, confidence="banner")
            for i in range(1, n + 1)]
    ctx, page = _annex(tmp_path, site, rows, devices)
    assert len(ctx["vulns"]["appendix_unverified"]["rows"]) == APPENDIX_CAP
    assert ctx["vulns"]["appendix_unverified"]["more"] == 1
    h = _section(page, "H")
    assert _tbody_rows(h) == n
    assert "more device and product rows." not in h


def test_appendix_i_lists_every_ruled_out_group_above_the_appendix_cap(tmp_path, site):
    n = APPENDIX_CAP + 5
    devices = [_device(i) for i in range(1, n + 1)]
    ruled = [_ruled(f"192.0.2.{i}", f"CVE-2026-9{i:03d}") for i in range(1, n + 1)]
    ctx, page = _annex(tmp_path, site, [], devices, ruled_out=ruled)
    assert len(ctx["vulns"]["appendix_ruled"]["rows"]) == APPENDIX_CAP
    assert ctx["vulns"]["appendix_ruled"]["more"] == 5
    i = _section(page, "I")
    assert _tbody_rows(i) == n
    assert "more device and service rows." not in i


def test_the_two_main_page_sentences_stay_and_every_cve_is_in_the_annex(tmp_path, site):
    devices = [_device(n) for n in range(1, 61)]
    rows = ([_row(f"192.0.2.{n}", f"CVE-2026-7{n:03d}", kev=True) for n in range(1, 56)]
            + [_row(f"192.0.2.{n}", f"CVE-2026-8{n:03d}") for n in range(56, 61)])
    ctx, annex = _annex(tmp_path, site, rows, devices)
    main = render_main(ctx)
    assert "every vulnerability match, host by host, is in the annex." in main
    assert "every match, device by device and host by host, is in the annex." in main
    for row in rows:
        assert row["cve"] in annex, row["cve"]


def test_the_fallback_annex_path_still_prints_the_cap_lines(tmp_path, site):
    """An older context with no annex copy still renders the capped tables and the leftover counts."""
    devices = [_device(20)] + [_device(n) for n in range(1, TABLE_CAP + 6) if n != 20]
    rows = ([_row("192.0.2.20", f"CVE-2026-3{i:03d}", cvss=round(1.0 + i * 0.5, 1))
             for i in range(HOST_ROW_CAP + 5)]
            + [_row(f"192.0.2.{n}", f"CVE-2026-7{n:03d}")
               for n in range(1, TABLE_CAP + 6) if n != 20])
    ctx, full = _annex(tmp_path, site, rows, devices, name="fallback")
    assert "annex" in ctx["vulns"]
    assert "more for this host" not in full and "more hosts." not in full
    ctx["vulns"] = {k: v for k, v in ctx["vulns"].items() if k != "annex"}
    page = render_annex(ctx)
    assert "5 more for this host" in page
    assert "more hosts." in page
