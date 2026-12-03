"""NEXT 465 / G9: the report v2 "Fix these first: actively exploited" block.

Made-up data only (documentation addresses 192.0.2.x, example names). The block lists
CVE matches whose knowledge-base row carries the CISA KEV flag, near the top of the
Fix first page. Banner-only KEV rows stay "check first" and are never counted as
confirmed (VULN-ACCURACY-29N).
"""
from __future__ import annotations

import re

import pytest

from scanengine.report import render_main
from scanengine.run import StageState
from scanengine.site import load_site
from test_report_context import STAGES, build_ctx, make_site, SITE

TITLE = "Fix these first: actively exploited"
MEANS = (
    "These CVEs are on CISA's list of known exploited vulnerabilities. "
    "That means the flaw is exploited somewhere in the world, not that it is proven on this device."
)
EMPTY = "None of the matched CVEs are on CISA's list of known exploited vulnerabilities."
CHECK_FIRST = "check first"


def _plain(html):
    return html.replace("&#39;", "'").replace("&apos;", "'")


def _row(device, cve, *, kev=False, confidence="distro", status="vulnerable",
         cvss=9.8, port=443, source="oval"):
    return {"device": device, "port": port, "cve": cve, "source": source,
            "confidence": confidence, "cvss": cvss, "kev": kev, "epss": 0.4,
            "status": status, "nuclei_hint": False, "cvss_version": "3.1"}


def _vulns(rows, *, kev_as_of="2026-11-14", ruled_out=None):
    kb = {"nvd": "2026-11-14", "epss": "2026-11-15",
          "line": "Knowledge base as of: NVD 2026-11-14, EPSS 2026-11-15"}
    if kev_as_of is not None:
        kb["kev"] = kev_as_of
        kb["line"] = "Knowledge base as of: NVD 2026-11-14, KEV 2026-11-14, EPSS 2026-11-15"
    return {"knowledge_base": kb, "vulns": rows, "ruled_out": list(ruled_out or [])}


def _ctx(tmp_path, site, rows, *, kev_as_of="2026-11-14", ruled_out=None, stages=None):
    over = {"vulns.json": _vulns(rows, kev_as_of=kev_as_of, ruled_out=ruled_out)}
    if stages is None:
        stages = dict(STAGES, vulns=StageState(state="done"))
    return build_ctx(tmp_path, site, over=over, stages=stages)


def _section(page, sid):
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


def test_the_fix_first_page_lists_kev_cves_in_the_block(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
        _row("192.0.2.9", "CVE-2026-4102", kev=False, confidence="distro"),
        _row("192.0.2.7", "CVE-2026-4103", kev=True, confidence="banner"),
    ]))
    body = _section(page, "fix-first")
    assert 'id="kev-first"' in body
    assert TITLE in body
    assert MEANS in _plain(body)
    assert "CVE-2026-4101" in body
    assert "CVE-2026-4103" in body
    assert "CVE-2026-4102" not in body
    # the block sits near the top of the Fix first page, before the ranked plan
    assert body.index('id="kev-first"') < body.index("Start at the top")


def test_banner_only_kev_rows_say_check_first_and_are_not_counted_as_confirmed(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
        _row("192.0.2.7", "CVE-2026-4103", kev=True, confidence="banner"),
    ])
    block = ctx["kev_first"]
    assert block is not None
    by_cve = {it["cve"]: it for it in block["items"]}
    assert by_cve["CVE-2026-4101"]["check_first"] is False
    assert by_cve["CVE-2026-4103"]["check_first"] is True
    assert block["confirmed"] == 1
    assert block["check_first"] == 1
    body = _section(render_main(ctx), "fix-first")
    start = body.index("CVE-2026-4103")
    chunk = body[start:start + 400]
    assert CHECK_FIRST in chunk
    assert "2 confirmed" not in body.lower()
    assert block["confirmed"] != 2


def test_the_block_says_kev_is_not_proven_on_this_device(tmp_path, site):
    body = _section(render_main(_ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
    ])), "fix-first")
    assert "exploited somewhere in the world" in body
    assert "not that it is proven on this device" in body


def test_no_kev_rows_prints_one_plain_line(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4102", kev=False, confidence="distro"),
    ])
    block = ctx["kev_first"]
    assert block is not None and block["items"] == []
    body = _section(render_main(ctx), "fix-first")
    assert TITLE in body
    assert EMPTY in _plain(body)
    assert "CVE-2026-4102" not in body
    assert MEANS not in _plain(body)


def test_the_block_is_left_out_when_vulns_did_not_run(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["kev_first"] is None
    page = render_main(ctx)
    assert TITLE not in page
    assert 'id="kev-first"' not in page
    assert EMPTY not in _plain(page)


def test_the_block_is_left_out_when_the_kev_list_is_missing(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
    ], kev_as_of=None)
    assert ctx["kev_first"] is None
    body = _section(render_main(ctx), "fix-first")
    assert "kev-first" not in body
    assert TITLE not in body


def test_a_ruled_out_kev_row_is_not_listed(tmp_path, site):
    ruled = [_row("192.0.2.5", "CVE-2026-4199", kev=True, confidence="distro",
                  status="ruled_out", source="oval")]
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.9", "CVE-2026-4101", kev=True, confidence="distro"),
    ], ruled_out=ruled)
    block = ctx["kev_first"]
    assert [it["cve"] for it in block["items"]] == ["CVE-2026-4101"]
    body = _section(render_main(ctx), "fix-first")
    assert "CVE-2026-4199" not in body


def test_hostile_text_in_the_block_is_escaped(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "<script>alert(1)</script>", kev=True, confidence="distro"),
    ])
    page = render_main(ctx)
    body = _section(page, "fix-first")
    assert 'id="kev-first"' in body
    chunk = body[body.index('id="kev-first"'):]
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in chunk
