"""NEXT 168 step 3: the main report v2 (scanengine/templates/report-main.html, report.render_main), the approved design's
eight pages over the context build_context returns. The figures are report_main's (tests/test_report_plan_parity_node.py
holds the plan against the console's); here: the page's parts, that it prints with nothing fetched, that what a run read
off the wire arrives as text, the plain words each finding and device carries, and the S3 client words."""
import re
from pathlib import Path

from scanengine import report_main
from scanengine.client_words import client_text
from scanengine.report import render_main
from test_report_context import F_AGENT, NOW, build_ctx, device, make_site, plant, port, SITE  # noqa: F401
from scanengine.report import build_context
from scanengine.site import load_site

import pytest

TEMPLATE = Path(__file__).resolve().parents[1] / "scanengine" / "templates" / "report-main.html"
HOSTILE = "<script>hostile</script>"
PARTS = ("cover", "glance", "fix-first", "findings", "cves", "network", "changes", "method")


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


@pytest.fixture
def ctx(tmp_path, site):
    return build_context(plant(tmp_path), site, NOW)


@pytest.fixture
def page(ctx):
    return render_main(ctx)


def _section(page, sid):
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


def test_the_eight_parts_in_the_designs_order(page):
    at = [page.index(f'id="{sid}"') for sid in PARTS]
    assert at == sorted(at)
    assert page.count('<section class="page') == len(PARTS)          # no analyst notes in the standard run: no section 8


def test_it_prints_with_nothing_fetched(page):
    assert "<script" not in page and not re.search(r'(src|href)="(https?:)?//', page) and "url(http" not in page
    assert page.count("data:font/ttf;base64,") == 5


def test_only_the_stylesheet_and_the_shapes_go_in_unescaped():
    """Every value a run supplies is autoescaped: the template marks one thing safe, the package's own stylesheet."""
    src = TEMPLATE.read_text(encoding="utf-8")
    assert re.findall(r"\|\s*safe", src) == ["| safe"] and "{{ v2_css | safe }}" in src


def test_a_hostile_device_name_is_text_on_every_page(tmp_path, site):
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": [device("192.0.2.7", netbios=HOSTILE, role="camera", ports=[port(80, service="http")])],
        "findings.json": {"findings": [dict(F_AGENT, devices=[{"id": "192.0.2.7", "name": HOSTILE}])], "rule_errors": []},
        "diff.json": None, "wazuh.json": None})
    page = render_main(ctx)
    assert HOSTILE not in page and "&lt;script&gt;hostile&lt;/script&gt;" in page and "<script" not in page


def test_every_fix_says_what_it_means_and_what_to_do(ctx, page):
    fix = _section(page, "fix-first")
    assert ctx["plan"]["items"]
    for it in ctx["plan"]["items"]:
        assert it["means"] and it["means"] in fix.replace("&#39;", "'")
        assert f"<b>What to do:</b> {it['text']}" in fix


def test_every_finding_row_says_what_its_level_means(ctx, page):
    body = _section(page, "findings")
    for f in ctx["findings"]:
        assert report_main.LEVEL_MEANS[f["severity"]] in body


def test_titles_and_actions_print_in_client_words(ctx, page):
    """S3 (the pen, 29 Nov): the main report prints finding titles and actions as the LAN console does; the annex keeps the
    verbatim technical title. The plan's raw title stays in the context (title_raw) for the annex."""
    body = _section(page, "findings")
    for f in ctx["findings"]:
        assert client_text(f["title"]) in body.replace("&#39;", "'")
        assert f'Action: {client_text(f["action"])}' in body.replace("&#39;", "'")
    for it in ctx["plan"]["items"]:
        assert it["title"] == client_text(it["title_raw"])


def test_each_device_once_with_name_address_type_and_worst_problem(ctx, page):
    body = _section(page, "network")
    listed = [d for a in ctx["network"]["areas"] for d in a["devices"]]
    assert sorted(d["id"] for d in listed) == sorted(d["id"] for d in ctx["appendix_inventory"])
    for d in listed:
        row = re.search(rf"<tr><td><b>{re.escape(d['name'])}</b></td><td class=\"mono\">{re.escape(', '.join(d['ips']))}</td>"
                        rf"<td>{re.escape(d['role'])}</td><td>(.*?)</td></tr>", body, re.S)
        assert row, d
        assert d["worst_word"] in row.group(1)


def test_a_fragile_device_says_why_it_was_left_alone(ctx, page):
    body = _section(page, "network")
    assert ctx["network"]["fragile"]
    for d in ctx["network"]["fragile"]:
        assert d["why"] and d["why"] in body.replace("&#39;", "'")
    assert report_main.FRAGILE_MEANS in body


def test_a_figure_the_run_did_not_count_is_a_word_never_a_nought(ctx, page):
    """The standard run has no vulns step: "already used by attackers" is not checked, never 0."""
    kev = next(g for g in ctx["glance"] if g["key"] == "kev")
    assert kev["value"] is None and kev["word"]
    cover = _section(page, "cover")
    assert f'<b class="word">{kev["word"]}</b><span>already used by attackers</span>' in cover


def test_the_partial_run_sentence_is_v1s_word_for_word(tmp_path, site):
    ctx = build_context(plant(tmp_path, state="partial", stages={
        "discover": {"state": "failed", "reason": "boom"}}), site, NOW)
    page = render_main(ctx)
    assert ctx["meta"]["failed_stages"] == ["discover"]
    assert ("— these\n    stages failed, so what they would have looked at was never looked at, and everything in this\n"
            "    report is what the rest of the run saw.") in page
