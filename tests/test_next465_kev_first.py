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
from scanengine.vulnkb.model import NOT_SERVER, RULED_OUT, UNVERIFIED
from test_report_context import STAGES, build_ctx, device, make_site, SITE

TITLE = "Fix these first: actively exploited"
MEANS = (
    "These CVEs are on CISA's list of known exploited vulnerabilities. "
    "That means the flaw is exploited somewhere in the world, not that it is proven on this device."
)
EMPTY = "None of the matched CVEs are on CISA's list of known exploited vulnerabilities."
CHECK_LINE = (
    "Where a note follows a device, the flaw was not confirmed there "
    "(for example, the version was read from a banner only); confirm it on the device before treating it as present."
)
ANNEX = "More detail per device is in the annex."
BANNER_LABEL = "known exploited, version banner only"
UNVERIFIED_LABEL = "distro-patched, unverified"
CLIENT_LABEL = "SSH client-side only"

ALL_BANNER_TEXT = (
    f"{TITLE} {MEANS} "
    f"CVE-2026-4103 CAM01 (192.0.2.7) - {BANNER_LABEL}; "
    f"ADMIN (192.0.2.9) - {BANNER_LABEL} "
    f"{CHECK_LINE} {ANNEX}"
)
MIXED_TEXT = (
    f"{TITLE} {MEANS} "
    f"CVE-2026-4101 FILE01 (192.0.2.5); "
    f"CAM01 (192.0.2.7) - {BANNER_LABEL} "
    f"{CHECK_LINE} {ANNEX}"
)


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


def _ctx(tmp_path, site, rows, *, kev_as_of="2026-11-14", ruled_out=None, stages=None, over=None):
    doc = {"vulns.json": _vulns(rows, kev_as_of=kev_as_of, ruled_out=ruled_out)}
    if over:
        doc.update(over)
    if stages is None:
        stages = dict(STAGES, vulns=StageState(state="done"))
    return build_ctx(tmp_path, site, over=doc, stages=stages)


def _section(page, sid):
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


def _plain(html):
    return html.replace("&#39;", "'").replace("&apos;", "'")


def _block_text(page):
    body = _section(page, "fix-first")
    m = re.search(r'<div class="kev-first" id="kev-first">(.*?)</div>', body, re.S)
    assert m, body
    text = re.sub(r"</(?:p|li|h2|ul|div)>", " ", m.group(1), flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", _plain(text)).strip()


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
    text = _block_text(page)
    assert TITLE in text
    assert MEANS in text
    assert "CVE-2026-4101" in text
    assert "CVE-2026-4103" in text
    assert "CVE-2026-4102" not in text
    assert body.index('id="kev-first"') < body.index("Start at the top")


def test_banner_only_kev_rows_are_labelled_and_not_counted_as_confirmed(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
        _row("192.0.2.7", "CVE-2026-4103", kev=True, confidence="banner"),
    ])
    block = ctx["kev_first"]
    by_cve = {it["cve"]: it for it in block["items"]}
    assert set(by_cve) == {"CVE-2026-4101", "CVE-2026-4103"}
    assert by_cve["CVE-2026-4101"]["check_first"] is False
    assert by_cve["CVE-2026-4101"]["devices"] == [
        {"id": "192.0.2.5", "name": "FILE01", "check_first": False, "label": None},
    ]
    assert by_cve["CVE-2026-4103"]["check_first"] is True
    assert by_cve["CVE-2026-4103"]["devices"] == [
        {"id": "192.0.2.7", "name": "CAM01", "check_first": True, "label": BANNER_LABEL},
    ]
    assert "confirmed" not in block and "check_first" not in block
    text = _block_text(render_main(ctx))
    assert "CVE-2026-4101 FILE01 (192.0.2.5)" in text
    assert f"CVE-2026-4103 CAM01 (192.0.2.7) - {BANNER_LABEL}" in text
    assert "check first" not in text
    assert CHECK_LINE in text


def test_the_block_says_kev_is_not_proven_on_this_device(tmp_path, site):
    text = _block_text(render_main(_ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
    ])))
    assert "exploited somewhere in the world" in text
    assert "not that it is proven on this device" in text
    assert CHECK_LINE not in text


def test_no_kev_rows_prints_one_plain_line(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4102", kev=False, confidence="distro"),
    ])
    block = ctx["kev_first"]
    assert block is not None and block["items"] == []
    text = _block_text(render_main(ctx))
    assert text == f"{TITLE} {EMPTY}"
    assert "CVE-2026-4102" not in text
    assert MEANS not in text
    assert ANNEX not in text


def test_the_block_is_left_out_when_vulns_did_not_run(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["kev_first"] is None
    page = render_main(ctx)
    assert 'id="kev-first"' not in page
    assert TITLE not in page
    assert EMPTY not in _plain(page)


def test_the_block_is_left_out_when_the_kev_list_is_missing(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
    ], kev_as_of=None)
    assert ctx["kev_first"] is None
    body = _section(render_main(ctx), "fix-first")
    assert "kev-first" not in body
    assert TITLE not in body


def test_the_block_is_left_out_when_vulns_json_has_no_knowledge_base(tmp_path, site):
    rows = [_row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro")]
    ctx = build_ctx(tmp_path, site, over={"vulns.json": {"vulns": rows}},
                    stages=dict(STAGES, vulns=StageState(state="done")))
    assert ctx["kev_first"] is None
    body = _section(render_main(ctx), "fix-first")
    assert "kev-first" not in body
    assert EMPTY not in _plain(body)


def test_the_block_is_left_out_when_vulns_json_is_a_bare_list(tmp_path, site):
    rows = [_row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro")]
    ctx = build_ctx(tmp_path, site, over={"vulns.json": rows},
                    stages=dict(STAGES, vulns=StageState(state="done")))
    assert ctx["kev_first"] is None
    body = _section(render_main(ctx), "fix-first")
    assert "kev-first" not in body
    assert EMPTY not in _plain(body)


def test_a_ruled_out_kev_row_is_not_listed(tmp_path, site):
    ruled = [_row("192.0.2.5", "CVE-2026-4199", kev=True, confidence="distro",
                  status=RULED_OUT, source="oval")]
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.9", "CVE-2026-4101", kev=True, confidence="distro"),
    ], ruled_out=ruled)
    assert [it["cve"] for it in ctx["kev_first"]["items"]] == ["CVE-2026-4101"]
    assert "CVE-2026-4199" not in _block_text(render_main(ctx))


def test_a_ruled_out_kev_row_inside_vulns_is_not_listed(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.9", "CVE-2026-4101", kev=True, confidence="distro"),
        _row("192.0.2.5", "CVE-2026-4199", kev=True, confidence="distro", status=RULED_OUT),
    ])
    assert [it["cve"] for it in ctx["kev_first"]["items"]] == ["CVE-2026-4101"]
    assert "CVE-2026-4199" not in _block_text(render_main(ctx))


def test_all_banner_and_mixed_text_is_pinned(tmp_path, site):
    all_banner = render_main(_ctx(tmp_path / "all", site, [
        _row("192.0.2.7", "CVE-2026-4103", kev=True, confidence="banner"),
        _row("192.0.2.9", "CVE-2026-4103", kev=True, confidence="banner", port=80),
    ]))
    assert _block_text(all_banner) == ALL_BANNER_TEXT
    assert "check first" not in ALL_BANNER_TEXT and "check first" not in MIXED_TEXT
    mixed = render_main(_ctx(tmp_path / "mixed", site, [
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro"),
        _row("192.0.2.7", "CVE-2026-4101", kev=True, confidence="banner", port=80),
    ]))
    assert _block_text(mixed) == MIXED_TEXT


def test_an_unverified_kev_row_says_distro_patched_not_banner_only(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.7", "CVE-2026-4106", kev=True, confidence="banner", status=UNVERIFIED),
    ])
    item = ctx["kev_first"]["items"][0]
    assert item["cve"] == "CVE-2026-4106"
    assert item["check_first"] is True
    assert item["devices"][0]["label"] == UNVERIFIED_LABEL
    text = _block_text(render_main(ctx))
    assert f"CVE-2026-4106 CAM01 (192.0.2.7) - {UNVERIFIED_LABEL}" in text
    assert BANNER_LABEL not in text
    assert CHECK_LINE in text


def test_a_client_side_kev_row_shows_its_reason_label(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4107", kev=True, confidence="distro", status=NOT_SERVER),
    ])
    assert ctx["kev_first"]["items"][0]["devices"][0]["label"] == CLIENT_LABEL
    assert CLIENT_LABEL in _block_text(render_main(ctx))


def test_the_same_cve_and_device_on_two_ports_collapses_and_confirmed_wins(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4108", kev=True, confidence="banner", port=22),
        _row("192.0.2.5", "CVE-2026-4108", kev=True, confidence="distro", port=443, cvss=7.0),
    ])
    items = ctx["kev_first"]["items"]
    assert len(items) == 1 and items[0]["cve"] == "CVE-2026-4108"
    assert items[0]["check_first"] is False
    assert items[0]["devices"] == [
        {"id": "192.0.2.5", "name": "FILE01", "check_first": False, "label": None},
    ]
    text = _block_text(render_main(ctx))
    assert text.count("192.0.2.5") == 1
    assert BANNER_LABEL not in text
    assert CHECK_LINE not in text


def test_items_are_ordered_confirmed_then_check_first_then_cvss_then_id(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.7", "CVE-2026-4105", kev=True, confidence="banner", cvss=9.9),
        _row("192.0.2.5", "CVE-2026-4101", kev=True, confidence="distro", cvss=5.0),
        _row("192.0.2.5", "CVE-2026-4102", kev=True, confidence="distro", cvss=9.0),
        _row("192.0.2.9", "CVE-2026-4104", kev=True, confidence="banner", cvss=1.0),
    ])
    assert [it["cve"] for it in ctx["kev_first"]["items"]] == [
        "CVE-2026-4102", "CVE-2026-4101", "CVE-2026-4105", "CVE-2026-4104",
    ]


def test_a_likely_vmsa_kev_row_is_listed_and_not_check_first(tmp_path, site):
    ctx = _ctx(tmp_path, site, [
        _row("192.0.2.5", "CVE-2026-4109", kev=True, source="vmsa",
             confidence="product-build", cvss=8.1),
    ])
    item = ctx["kev_first"]["items"][0]
    assert item == {
        "cve": "CVE-2026-4109",
        "check_first": False,
        "devices": [{"id": "192.0.2.5", "name": "FILE01", "check_first": False, "label": None}],
        "cvss": 8.1,
    }
    text = _block_text(render_main(ctx))
    assert "CVE-2026-4109 FILE01 (192.0.2.5)" in text
    assert CHECK_LINE not in text
    assert BANNER_LABEL not in text


def test_the_block_caps_at_eight_cves_and_six_devices_then_names_the_annex(tmp_path, site):
    hosts = [device(f"192.0.2.{20 + i}", netbios=(f"HOST{i}" if i == 0 else None))
             for i in range(12)]
    rows = []
    for n in range(20):
        cve = f"CVE-2026-{4301 + n}"
        for host in hosts:
            rows.append(_row(host["id"], cve, kev=True, confidence="banner", cvss=5.0,
                             port=80 + n))
    ctx = _ctx(tmp_path, site, rows, over={"inventory.json": hosts})
    items = ctx["kev_first"]["items"]
    assert [it["cve"] for it in items] == [f"CVE-2026-{4301 + n}" for n in range(20)]
    assert all(len(it["devices"]) == 12 for it in items)
    assert [d["id"] for d in items[0]["devices"]] == [f"192.0.2.{20 + i}" for i in range(12)]
    text = _block_text(render_main(ctx))
    shown = [f"CVE-2026-{4301 + n}" for n in range(8)]
    hidden = [f"CVE-2026-{4301 + n}" for n in range(8, 20)]
    for cve in shown:
        assert cve in text
    for cve in hidden:
        assert cve not in text
    assert "and 12 more" in text
    assert "HOST0 (192.0.2.20)" in text
    assert "192.0.2.25" in text
    assert "192.0.2.26" not in text
    assert "and 6 more" in text
    assert ANNEX in text
    assert CHECK_LINE in text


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
