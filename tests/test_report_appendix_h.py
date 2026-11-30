"""G1: Appendix H groups the unverified CVE matches by device, port and product.

Why: one Apache 2.4.52 (Ubuntu) banner on two hosts produced 168 rows, one per CVE, and took eight
pages of a 29-page report with the CVE column wrapping. Appendix H now prints one row per
(device, port, product): a count, the highest CVSS in that group, the KEV ids it carries, and every
CVE id. The count the summary and section 2b quote (`vulns.unverified`) stays the number of CVE
rows. Appendix G lists every no-fix row, which also counts in the totals.

Synthetic data only: RFC 5737 addresses, invented products and CVE ids.
"""
import re

import pytest

import test_report_context as trc
from scanengine.report import render_annex, render_main
from scanengine.report_vulns import summary_point, vulns_context
from scanengine.site import load_site
from test_report_context import checked_vulns  # noqa: E402

UNVERIFIED = "distro-patched, unverified"
APACHE = "Apache httpd 2.4.52 ((Ubuntu))"
NGINX = "nginx 1.18 ((Ubuntu))"
SSH = "OpenSSH 8.9p1 ((Ubuntu))"


def _web01():
    return trc.device("192.0.2.20", netbios="WEB01", role="server",
                      ports=[trc.port(80, service="http", product=APACHE)])


def _web01_two_ports():
    return trc.device("192.0.2.20", netbios="WEB01", role="server",
                      ports=[trc.port(80, service="http", product=APACHE),
                             trc.port(443, service="https", product=APACHE)])


def _file02():
    return trc.device("192.0.2.21", netbios="FILE02", role="server",
                      ports=[trc.port(80, service="http", product=APACHE)])


def _row(device, port, cve, cvss, *, kev=False, status=UNVERIFIED, confidence="banner"):
    """One vulns.json row as scanengine.vulnkb.model writes it."""
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "epss": None,
            "confidence": confidence, "status": status, "source": "oval"}


# three unverified CVEs on WEB01's Apache, one on FILE02's Apache, plus one real (shown) match
THREE = [_row("192.0.2.20", 80, "CVE-2026-1002", 5.5),
         _row("192.0.2.20", 80, "CVE-2026-1001", 9.8, kev=True),
         _row("192.0.2.20", 80, "CVE-2026-1003", None)]
ONE = _row("192.0.2.21", 80, "CVE-2026-1004", 4.0)
CONFIRMED = _row("192.0.2.20", 80, "CVE-2026-2001", 8.1, status="vulnerable", confidence="distro")


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _v(rows, devices):
    return vulns_context(rows, devices, stage=None)


def _page(tmp_path, site, rows, devices):
    ctx = trc.build_ctx(tmp_path, site)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = _v(rows, devices)
    return render_main(ctx), render_annex(ctx)


def appendix_h(pages):
    """Appendix H: its own section of the annex (`annex-h`)."""
    annex = pages[1]
    i = annex.index('<section id="annex-h"')
    return annex[i:annex.index("</section>", i)]


def cells(body, needle):
    """The cells of the one appendix row carrying this text."""
    hits = [re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)
            for r in re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.S) if needle in r]
    assert len(hits) == 1, f"expected one row holding {needle!r}, found {len(hits)}"
    return hits[0]


def css_of(html):
    return "\n".join(re.findall(r"<style>(.*?)</style>", html, re.S))


# --- the grouped rows ---------------------------------------------------------------------------

def test_unverified_rows_become_one_row_per_device_and_product():
    v = _v([*THREE, ONE, CONFIRMED], [_web01(), _file02()])
    groups = v["appendix_unverified"]["rows"]
    assert len(groups) == 2
    assert [(g["id"], g["port"], g["product"], g["count"]) for g in groups] == [
        ("192.0.2.20", 80, APACHE, 3),       # the KEV-carrying group first
        ("192.0.2.21", 80, APACHE, 1)]
    assert v["appendix_unverified"]["more"] == 0


def test_a_group_lists_its_cves_by_cvss_then_id_and_its_kev_ids():
    top = _v([*THREE, ONE], [_web01(), _file02()])["appendix_unverified"]["rows"][0]
    assert top["cves"] == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]
    assert top["kev"] == ["CVE-2026-1001"]
    assert top["max_cvss_label"] == "9.8"
    assert top["name"] == "WEB01"


def test_a_group_with_no_kev_carries_no_kev_id():
    last = _v([*THREE, ONE], [_web01(), _file02()])["appendix_unverified"]["rows"][-1]
    assert last["kev"] == [] and last["cves"] == ["CVE-2026-1004"]
    assert last["max_cvss_label"] == "4.0"


def test_a_cve_with_no_cvss_never_lends_a_group_its_score():
    v = _v([_row("192.0.2.21", 80, "CVE-2026-1004", None),
            _row("192.0.2.21", 80, "CVE-2026-1005", 3.1)], [_file02()])
    g = v["appendix_unverified"]["rows"][0]
    assert g["max_cvss_label"] == "3.1" and g["cves"] == ["CVE-2026-1005", "CVE-2026-1004"]
    only = _v([_row("192.0.2.21", 80, "CVE-2026-1006", None)], [_file02()])
    assert only["appendix_unverified"]["rows"][0]["max_cvss_label"] == "CVSS unknown"


def test_grouping_never_merges_two_ports_of_one_device():
    rows = [*THREE, _row("192.0.2.20", 443, "CVE-2026-1010", 9.9, kev=True)]
    groups = _v(rows, [_web01_two_ports()])["appendix_unverified"]["rows"]
    assert [(g["port"], g["count"], g["cves"]) for g in groups] == [
        # one KEV, the same count as port 80 but a higher top CVSS: its own row, printed first
        (443, 1, ["CVE-2026-1010"]),
        (80, 3, ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"])]


def test_groups_order_by_kev_count_then_highest_cvss_then_device():
    rows = [_row("192.0.2.30", 80, "CVE-2026-1101", 6.0),
            _row("192.0.2.30", 443, "CVE-2026-1102", 6.0),
            _row("192.0.2.31", 22, "CVE-2026-1103", 6.0),
            _row("192.0.2.32", 22, "CVE-2026-1104", 10.0),
            _row("192.0.2.32", 80, "CVE-2026-1105", 1.0, kev=True),
            _row("192.0.2.32", 80, "CVE-2026-1106", 2.0, kev=True)]
    devices = [trc.device(ip, ports=[trc.port(n, product=p) for n, p in pp])
               for ip, pp in (("192.0.2.30", [(80, NGINX), (443, NGINX)]),
                              ("192.0.2.31", [(22, SSH)]),
                              ("192.0.2.32", [(22, SSH), (80, NGINX)]))]
    groups = _v(rows, devices)["appendix_unverified"]["rows"]
    assert [(g["id"], g["port"], len(g["kev"]), g["max_cvss_label"]) for g in groups] == [
        ("192.0.2.32", 80, 2, "2.0"),       # two KEVs beat any CVSS
        ("192.0.2.32", 22, 0, "10.0"),      # then the highest CVSS
        ("192.0.2.30", 80, 0, "6.0"),       # then device order, then port order
        ("192.0.2.30", 443, 0, "6.0"),
        ("192.0.2.31", 22, 0, "6.0")]


def test_the_cap_now_counts_groups_and_still_says_how_many_are_left_out():
    rows, devices = [], []
    for n in range(201):                              # 201 groups of two CVEs each
        ip = f"192.0.2.{n + 10}"
        devices.append(trc.device(ip, ports=[trc.port(80, product=APACHE)]))
        rows.append(_row(ip, 80, f"CVE-2026-{2000 + n}", 1.0))
        rows.append(_row(ip, 80, f"CVE-2026-{3000 + n}", 2.0))
    v = _v(rows, devices)
    assert len(v["appendix_unverified"]["rows"]) == 200
    assert v["appendix_unverified"]["more"] == 1        # one group left out, not two CVE rows
    assert v["unverified"] == 402                       # the count stays the number of CVE rows


def test_the_summary_and_section_2b_still_count_cve_rows_not_groups(tmp_path, site):
    v = _v([*THREE, ONE], [_web01(), _file02()])
    assert v["unverified"] == 4
    point = summary_point({**v, "status": "done", "shown": 0, "devices": 0, "kev": 0, "banner": 0})
    assert "4 possible, listed apart in Appendix H (4 distro-patched, unverified)" in point
    main, annex = _page(tmp_path, site, [*THREE, ONE], [_web01(), _file02()])
    sec = main[main.index('id="cves">'):]
    sec = sec[:sec.index("</section>")]
    assert "4 possible, see Appendix H." in sec


def test_appendix_g_is_still_one_row_per_cve():
    nofix = {"device": "192.0.2.21", "port": 22, "cve": "CVE-2026-3001", "cvss": 5.0, "kev": False,
             "epss": None, "confidence": "distro", "status": "vulnerable, no fix released",
             "source": "oval"}
    v = _v([nofix, *THREE], [_file02(), _web01()])
    assert [r["cve"] for r in v["appendix_nofix"]["rows"]] == ["CVE-2026-3001"]
    assert v["shown"] == 1       # THREE are unverified (possible): only the no-fix row is a headline row


# --- the rendered appendix ----------------------------------------------------------------------

def test_the_appendix_prints_one_row_per_group_with_every_cve_id(tmp_path, site):
    body = appendix_h(_page(tmp_path, site, [*THREE, ONE], [_web01(), _file02()]))
    assert "One row per device, product and reason; every CVE id is listed." in body
    assert "<th>Why apart</th>" in body       # VULN-ACCURACY-29N: each group says why it is apart
    assert "<th>CVEs</th>" in body and "<th>Highest CVSS</th>" in body
    row = cells(body, "WEB01")
    assert row[0] == 'WEB01 (<span class="mono">192.0.2.20</span>)'
    assert row[1] == f"80 {APACHE}"
    assert row[2] == "the distribution has most likely patched it; not confirmed"
    assert row[3] == "3"
    assert row[4] == "9.8"
    assert row[5] == "CVE-2026-1001"
    assert row[6] == "CVE-2026-1001, CVE-2026-1002, CVE-2026-1003"


def test_a_group_with_no_kev_renders_none(tmp_path, site):
    body = appendix_h(_page(tmp_path, site, [*THREE, ONE], [_web01(), _file02()]))
    assert cells(body, "FILE02")[5] == "none"


def test_every_cve_id_appears_once_in_the_cve_id_column_and_never_as_its_own_row(tmp_path, site):
    body = appendix_h(_page(tmp_path, site, [*THREE, ONE], [_web01(), _file02()]))
    listed = [cve for row in re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.S)
              for last in [re.findall(r"<td[^>]*>(CVE[^<]*)</td>", row)[-1:]]
              for cve in (last[0].split(", ") if last else [])]
    assert sorted(listed) == sorted([r["cve"] for r in [*THREE, ONE]])   # each exactly once
    assert body.split("<tbody>")[1].split("</tbody>")[0].count("</tr>") == 2   # one row per group


def test_no_css_sets_the_cve_id_list_smaller_than_the_table_font(tmp_path, site):
    css = css_of(_page(tmp_path, site, [*THREE, ONE], [_web01(), _file02()])[1])
    # split on "}" rather than a [^{}]*unverified[^{}]* regex: the inlined base64 fonts are megabytes with no brace in
    # them, and that regex backtracks over them quadratically (it hung this file for minutes)
    blocks = [rule.split("{", 1)[1] for rule in css.split("}") if "{" in rule and "unverified" in rule.split("{", 1)[0]]
    assert blocks, "the appendix's own CSS rule is gone"
    assert all("font-size" not in b for b in blocks), blocks
    assert any("overflow-wrap" in b for b in blocks), "the CVE id list is not set to wrap"
