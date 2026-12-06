"""NEXT 499 (NEXT 366 product-review minors 1, 2, 4, 5): one plain name for the per-device KEV figure,
the management summary's row count named apart from it, the possible banner-only ones said to be included,
and the web-template-kev fix line's new "· 1 CVE" pinned on both report and console.

Documentation addresses and made-up CVE ids only."""
import json
from pathlib import Path

from test_l98_js_modules_parse import needs_node
from test_report_context import NOW, STAGES, StageState, device, make_site, plant, port, run_files
from test_uip_a3_one_stop_source_node import UI, _node

from scanengine import report_plan, report_vulns
from scanengine.report import build_context, render_main
from scanengine.report_main import glance_of
from scanengine.site import load_site

ROOT = Path(__file__).resolve().parent.parent

D1, D2 = "192.0.2.10", "192.0.2.11"
CVE1 = "CVE-2099-0001"
FIGURE_NAME = "Known-exploited CVEs, counted per device"


def _row(dev, cve=CVE1, **kw):
    return {"device": dev, "port": 22, "cve": cve, "cvss": 9.8, "kev": True,
            "confidence": "distro", "status": "vulnerable", **kw}


def _banner(dev, cve=CVE1, **kw):
    return _row(dev, cve, confidence="banner", status="possible, version banner only", **kw)


def _glance(plan):
    return next(g for g in glance_of({"devices": 2, "unknown_role": 0}, plan, {"fragile": []})
                if g["key"] == "kev")


def test_cover_and_glance_give_the_per_device_figure_one_name():
    """Minor 1: the cover span and the page-2 row label are the same name (cover keeps its lower-case style)."""
    g = _glance({"ran": True, "kev": 2, "kev_unlisted": False, "count": 3, "unchecked_why": None})
    assert g["label"] == FIGURE_NAME
    cover = (ROOT / "scanengine" / "templates" / "report-main.html").read_text()
    assert "<span>known-exploited CVEs, counted per device</span>" in cover
    assert "one per device" not in cover                 # minor 2: "at most one" is gone


def test_the_figure_means_says_possible_banner_matches_are_included():
    """Minor 5 + fix r1 F1: the count includes possible version-banner ones, and says so without reusing
    "listed apart", which elsewhere (Home, Appendix H) always means NOT counted."""
    means = _glance({"ran": True, "kev": 1, "kev_unlisted": False, "count": 1, "unchecked_why": None})["means"]
    assert "counted once per device" in means
    assert "possible" in means and "version banner" in means
    assert "included in this count and also listed in Appendix H" in means
    assert "listed apart" not in means


def test_the_console_home_sentence_names_matches_and_keeps_possible_ones_apart():
    """Fix r1 F1/F2: Home's number is the confirmed/likely-row count (the report's summary point), so it says
    "known-exploited match(es)"; its possible ones are not in that number, and "listed apart" keeps that one meaning."""
    home = (ROOT / "app" / "static" / "ui" / "pages" / "home.js").read_text()
    assert "${pl(t.kev, 'known-exploited match', 'known-exploited matches')}" in home
    assert "known-exploited, on the CISA list" not in home       # F2: the old two-names phrasing is gone
    assert "possible, listed apart and not counted" in home       # F1: true for Home, and the only meaning now
    assert "included" not in home                                 # F1: Home never says possible ones are counted


def test_the_summary_point_counts_matches_and_not_the_per_device_figure():
    """Minor 4: one confirmed CVE on one device and the same CVE possible (banner only) on another is 2 on the
    cover but 1 confirmed/likely match in the management point; the nouns must not read as one number."""
    rows = [_row(D1), _banner(D2)]
    devices = [{"id": D1, "ports": [{"port": 22}]}, {"id": D2, "ports": [{"port": 22}]}]
    plan = report_plan.build_plan(devices, [], rows)
    assert plan.kev_pairs == 2                            # one CVE on each of two devices
    v = report_vulns.vulns_context(rows, devices, StageState(state="done", counts={}), ruled_out=[])
    point = report_vulns.summary_point(v)
    assert "1 known-exploited match" in point and "1 known-exploited)" not in point
    assert "known-exploited matches" in report_vulns.summary_point(
        report_vulns.vulns_context([_row(D1), _row(D2)], devices, StageState(state="done", counts={}), ruled_out=[]))


def _web_finding():
    return {"rule": "web-template-kev", "severity": "high",
            "title": f"The check for {CVE1} matched: a flaw attackers already use",
            "action": "Update the affected software, then scan again to confirm.", "cve": CVE1,
            "devices": [{"id": D1, "name": "HOST01"}]}


def test_the_report_web_template_fix_line_carries_its_one_cve(tmp_path):
    """Minor 3 (report): NEXT 366 made the plan item carry the finding's CVE, so its fix line shows "· 1 CVE"."""
    make_site(tmp_path)
    dev = device(D1, netbios="HOST01", role="server", ports=[port(22, service="ssh", product="OpenSSH 8.9p1")])
    files = {"inventory.json": [dev],
             "findings.json": {"findings": [_web_finding()], "rule_errors": []},
             "vulns.json": {"knowledge_base": {"nvd": "2026-11-14", "kev": "2026-11-14",
                                               "epss": "2026-11-14", "line": "KB"},
                            "vulns": [], "ruled_out": []}}
    ctx = build_context(plant(tmp_path, artefacts=run_files(files),
                              stages={**STAGES, "vulns": StageState(state="done")}),
                        load_site("lab", root=tmp_path), NOW)
    [item] = [i for i in ctx["plan"]["items"] if i["key"].startswith("f:web-template-kev")]
    assert item["cves"] == 1
    page = render_main(ctx)
    fix = page[page.index('id="fix-first"'):]
    # fix r1 F4: scope to the web-template-kev item's own block, not any item's "· 1 CVE"
    # (a rendered item spans several lines: data-key on the first, its tags on a later one)
    blocks = fix.split('<div class="fix" data-key="')[1:]
    own = next(b for b in blocks if b.startswith('f:web-template-kev'))
    assert "· 1 CVE" in own


@needs_node
def test_the_console_web_template_fix_line_carries_its_cve_chip_and_count():
    """Minor 3 (console): the same item's Fix-first line draws the CVE chip and the "1 CVE" reach count."""
    dev = {"id": D1, "names": {}, "ports": [], "possible": [], "vulns": []}
    finding = _web_finding()
    src = f"""
const m = await import({json.dumps((UI / 'model.js').as_uri())});
const {{ buildPlan }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});
const {{ view }} = await import({json.dumps((UI / 'pages' / 'fix.js').as_uri())});
const dev = {json.dumps(dev)};
const feed = {{ state: {{ findings: {json.dumps([finding])}, headline: [], devices: new Map([[{json.dumps(D1)}, dev]]) }},
  device: (id) => (id === {json.dumps(D1)} ? dev : undefined), devices: () => [dev] }};
const items = buildPlan(feed, m);
const esc = (x) => String(x ?? '');
const html = view.item(items[0], 0, {{ model: m, ui: {{ esc, sevMark: () => '', kevTag: () => '' }}, expanded: new Set() }});
console.log(JSON.stringify({{ cves: [...items[0].cves], html }}));
"""
    stub = ("globalThis.document = { querySelector: () => null, querySelectorAll: () => [], "
            "createElement: () => ({ remove() {} }), head: { appendChild() {} } };\n"
            "globalThis.window = { addEventListener() {}, removeEventListener() {} };\n")
    out = _node(stub + "(async () => {\n" + src + "\n})();")
    assert out["cves"] == [CVE1]
    assert f'data-cve="{CVE1}"' in out["html"]
    assert "<small>1 CVE</small>" in out["html"]