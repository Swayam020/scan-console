"""NEXT 366: the per-device known-exploited figure counts each known-exploited CVE once per device, not fix lines.

The same KEV CVE used to be counted twice on a device: once from the vuln-kev-confirmed finding and once from
the v: version group. Both twins that build the figure (scanengine/report_plan.py and the console's plan.js) now
count distinct (CVE, device) pairs: the same CVE on two devices is 2, two CVEs on one device is 2, and the
finding + version group for one CVE on one device is 1. A banner-only KEV CVE is one CVE on its device even
when the plan's banner item is merged away. Documentation addresses only."""
import json

import pytest

from test_l98_js_modules_parse import needs_node
from test_uip_a3_one_stop_source_node import UI, _node

from scanengine import report_main, report_plan

DEVS = [
    {"id": "192.0.2.10", "ports": [{"port": 22, "product": "OpenSSH", "version": "8.9p1", "service": "ssh"}]},
    {"id": "192.0.2.11", "ports": [{"port": 443, "product": "nginx", "version": "1.18.0", "service": "https"}]},
]
D1, D2 = "192.0.2.10", "192.0.2.11"
CVE1, CVE2 = "CVE-2099-0001", "CVE-2099-0002"


def _row(dev, cve=CVE1, **kw):
    return {"device": dev, "port": 22, "cve": cve, "cvss": 9.8, "kev": True,
            "confidence": "distro", "status": "vulnerable", **kw}


def _finding(devs, cve=None, rule="vuln-kev-confirmed"):
    f = {"rule": rule, "severity": "critical", "title": "Known-exploited CVE", "action": "Patch.",
         "devices": [{"id": d, "name": d} for d in devs]}
    if cve is not None:
        f["cve"] = cve
    return f


def _banner(dev, cve=CVE1, **kw):
    return _row(dev, cve, confidence="banner", status="possible, version banner only", **kw)


def test_the_confirmed_finding_and_the_version_group_count_one_cve_once():
    plan = report_plan.build_plan(DEVS, [_finding([D1])], [_row(D1)])
    assert [i.key for i in plan.items] == ["f:vuln-kev-confirmed", "v:OpenSSH 8.9p1"]   # two fix lines
    assert report_plan.kev_fixes(plan.items) == 2                     # the fix-line count is unchanged
    assert plan.kev_pairs == 1                                        # NEXT 366: one CVE on one device


def test_the_same_cve_on_two_devices_counts_two():
    plan = report_plan.build_plan(DEVS, [_finding([D1, D2])], [_row(D1), _row(D2)])
    assert plan.kev_pairs == 2


def test_two_different_cves_on_one_device_count_two():
    rows = [_row(D1, CVE1), _row(D1, CVE2)]
    plan = report_plan.build_plan(DEVS, [_finding([D1])], rows)
    assert plan.kev_pairs == 2


def test_a_banner_only_kev_cve_counts_once_even_when_its_plan_item_is_merged_away():
    """354 review case D: a banner-only KEV CVE beside a confirmed non-KEV match used to read 0."""
    banner_finding = {"rule": "vuln-kev-banner", "severity": "medium", "title": "banner", "action": "x",
                      "devices": [{"id": D1, "name": D1}]}
    rows = [_banner(D1), _row(D1, CVE2, kev=False)]
    plan = report_plan.build_plan(DEVS, [banner_finding], rows)
    assert "f:vuln-kev-banner" not in [i.key for i in plan.items]      # the confirmed match covers it
    assert plan.kev_pairs == 1


def test_a_web_check_and_a_version_row_for_one_cve_on_one_device_count_one():
    web = _finding([D1], cve=CVE1, rule="web-template-kev")
    plan = report_plan.build_plan(DEVS, [web], [_row(D1)])
    assert plan.kev_pairs == 1
    both = report_plan.build_plan(DEVS, [_finding([D1, D2], cve=CVE1, rule="web-template-kev")], [])
    assert both.kev_pairs == 2                                        # one CVE, two devices


def test_the_figures_words_say_one_cve_per_device():
    plan = {"ran": True, "kev": 2, "kev_unlisted": False, "count": 3, "unchecked_why": None}
    g = next(x for x in report_main.glance_of({"devices": 2, "unknown_role": 0}, plan, {"fragile": []})
             if x["key"] == "kev")
    assert g["value"] == 2
    assert "once per device" in g["means"] or "once for each device" in g["means"]
    assert "two devices" in g["means"] and "two different CVEs" in g["means"]
    assert "fix" not in g["means"].split("with or without")[0]               # no "fix lines" wording


def _js_plan(rows, findings, devs=DEVS):
    """The console twin on the same input: real model.js + plan.js, with the feed's device views."""
    devices = {d["id"]: {**d, "names": {}, "possible": []} for d in devs}
    headline = []
    for r in rows:
        if r.get("confidence") == "banner":
            devices[r["device"]]["possible"].append(r)
        elif r.get("status") != "fixed by distro backport":
            headline.append(r)
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"const {{ buildPlan }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});\n"
           f"const devs = {json.dumps(devices)};\n"
           f"const feed = {{ state: {{ findings: {json.dumps(findings)}, headline: {json.dumps(headline)},\n"
           "                        devices: new Map(Object.entries(devs)) },\n"
           "  device: (id) => devs[id], devices: () => Object.values(devs) };\n"
           "const items = buildPlan(feed, m);\n"
           "console.log(JSON.stringify({ pairs: items.kevPairs, k: items.kevFixes, h: items.kevHeld }));")
    stub = ("globalThis.document = { querySelector: () => null, querySelectorAll: () => [], "
        "createElement: () => ({ remove() {} }), head: { appendChild() {} } };\n"
        "globalThis.window = { addEventListener() {}, removeEventListener() {} };\n")
    return _node(stub + "(async () => {\n" + src + "\n})();")


CASES = {
    "finding + version group": ([_row(D1)], [_finding([D1])]),
    "one CVE, two devices": ([_row(D1), _row(D2)], [_finding([D1, D2])]),
    "two CVEs, one device": ([_row(D1, CVE1), _row(D1, CVE2)], [_finding([D1])]),
    "banner + confirmed non-KEV": ([_banner(D1), _row(D1, CVE2, kev=False)],
                                   [{"rule": "vuln-kev-banner", "severity": "medium", "title": "b", "action": "x",
                                     "devices": [{"id": D1, "name": D1}]}]),
    "web + version row": ([_row(D1)], [_finding([D1], cve=CVE1, rule="web-template-kev")]),
}


@needs_node
@pytest.mark.parametrize("rows,findings", list(CASES.values()), ids=list(CASES))
def test_the_two_twins_give_the_same_number(rows, findings):
    py = report_plan.build_plan(DEVS, findings, rows)
    js = _js_plan(rows, findings)
    assert js["pairs"] == py.kev_pairs, (js, [i.key for i in py.items])
    assert js["k"] == report_plan.kev_fixes(py.items)                 # the fix-line counts still agree
    assert js["h"] == report_plan.kev_held(py.items)

def test_a_kev_rule_finding_with_no_rows_counts_once_per_device():
    """vuln-kev-confirmed / vuln-kev-banner name no CVE: the finding is one flaw on each of its devices."""
    plan = report_plan.build_plan(DEVS, [_finding([D1, D2])], [])
    assert plan.kev_pairs == 2
    assert [i.key for i in plan.items] == ["f:vuln-kev-confirmed"]


def test_a_no_cve_finding_does_not_add_a_second_count_beside_its_row():
    """The rule finding is raised over the same rows, so one CVE on one device stays 1."""
    plan = report_plan.build_plan(DEVS, [_finding([D1])], [_row(D1)])
    assert plan.kev_pairs == 1


def test_a_cve_less_kev_row_counts_as_its_own_flaw_on_its_device():
    plan = report_plan.build_plan(DEVS, [], [_row(D1, cve=None)])
    assert plan.kev_pairs == 1
    both = report_plan.build_plan(DEVS, [], [_row(D1, cve=None), _row(D2, cve=None)])
    assert both.kev_pairs == 2                                         # same nameless row on two devices


@needs_node
@pytest.mark.parametrize("rows,findings", [
    ([], [_finding([D1, D2])]),
    ([_row(D1)], [_finding([D1])]),
    ([_row(D1, cve=None)], []),
], ids=["no-cve finding", "finding+row", "cve-less row"])
def test_the_twins_agree_for_cve_less_inputs(rows, findings):
    py = report_plan.build_plan(DEVS, findings, rows)
    js = _js_plan(rows, findings)
    assert js["pairs"] == py.kev_pairs


@needs_node
def test_fix_first_gate_reads_the_per_cve_figure_not_the_fix_lines():
    """354 case D: a banner-only KEV CVE has no fix line (its banner item was merged), but the figure is positive,
    so Fix first must not say "not checked" (NEXT 379's positive-count rule)."""
    banner = _banner(D1)
    dev = {"id": D1, "names": {}, "fragile": False, "ports": [], "vulns": [], "possible": [banner]}
    src = f"""
const m = await import({json.dumps((UI / 'model.js').as_uri())});
const {{ planData }} = await import({json.dumps((UI / 'pages' / 'fix.js').as_uri())});
const dev = {json.dumps(dev)};
const feed = {{ state: {{ findings: [], headline: [], devices: new Map([[{json.dumps(D1)}, dev]]),
                        phase: {{ live: false }}, run: {{ state: 'done' }},
                        coverage: {{ vulns: {{ word: 'checked' }} }} }},
  meta: {{ knowledge_base: {{ kev: null }} }}, device: (id) => (id === {json.dumps(D1)} ? dev : undefined),
  devices: () => [dev] }};
const d = planData(feed, m, 'all');
console.log(JSON.stringify({{ pairs: d.items.kevPairs, k: d.kevN, h: d.kevHeld, off: d.kevOff }}));"""
    stub = ("globalThis.document = { querySelector: () => null, querySelectorAll: () => [], "
            "createElement: () => ({ remove() {} }), head: { appendChild() {} } };\n")
    out = _node(stub + "(async () => {\n" + src + "\n})();")
    assert out == {"pairs": 1, "k": 0, "h": 0, "off": False}, out


# Rules 2/3 (input shapes + caps): the banner-only KEV row counts only where the engine's vuln-kev-banner rule can fire
# (rules.py _vuln_row_ok): confidence=banner, a status that is not set apart (ruled out / unverified / client-side / disputed),
# and a real CVE id. Table test: one behaviour, rows as data.
BANNER_SHAPES = [
    ("vulnerable banner", {"status": "vulnerable"}, True),
    ("banner-only status", {"status": "possible, version banner only"}, True),
    ("ruled out", {"status": "fixed by distro backport"}, False),
    ("distro-patched unverified", {"status": "distro-patched, unverified"}, False),
    ("client-side", {"status": "client-side flaw, not on this server"}, False),
    ("disputed", {"status": "disputed in NVD"}, False),
    ("not KEV", {"kev": False}, False),
]


@pytest.mark.parametrize("name,over,counts", BANNER_SHAPES, ids=[x[0] for x in BANNER_SHAPES])
def test_banner_row_shapes_count_only_where_the_rule_can_fire(name, over, counts):
    """No finding here: this is the extra-pair gate (a banner item the plan dropped). The engine would only have
    raised vuln-kev-banner for the firing shapes, and then the finding itself counts the CVE once."""
    banner = {**_banner(D1), **over}
    py = report_plan.build_plan(DEVS, [], [banner])
    assert (py.kev_pairs == 1) is counts, (name, py.kev_pairs)
    bf = {"rule": "vuln-kev-banner", "severity": "medium", "title": "banner", "action": "x",
          "devices": [{"id": D1, "name": D1}]}
    with_finding = report_plan.build_plan(DEVS, [bf], [banner])
    assert with_finding.kev_pairs == 1, (name, with_finding.kev_pairs)   # never double: finding + row + extra


@needs_node
@pytest.mark.parametrize("name,over,counts", BANNER_SHAPES, ids=[x[0] for x in BANNER_SHAPES])
def test_the_banner_shape_twins_agree(name, over, counts):
    banner = {**_banner(D1), **over}
    bf = {"rule": "vuln-kev-banner", "severity": "medium", "title": "banner", "action": "x",
          "devices": [{"id": D1, "name": D1}]}
    py = report_plan.build_plan(DEVS, [], [banner])
    js = _js_plan([banner], [])
    assert js["pairs"] == py.kev_pairs, (name, js, py.kev_pairs)
    py2 = report_plan.build_plan(DEVS, [bf], [banner])
    js2 = _js_plan([banner], [bf])
    assert js2["pairs"] == py2.kev_pairs, (name, js2, py2.kev_pairs)


def test_the_report_figure_is_one_for_a_finding_and_a_version_group_on_one_device(tmp_path):
    """The full report path (build_context -> plan_of), not only build_plan: the client figure is 1."""
    import test_report_context as trc
    from scanengine.report import build_context
    from scanengine.site import load_site
    trc.make_site(tmp_path)
    site = load_site(trc.SITE, root=tmp_path)
    dev = trc.device("192.0.2.10", netbios="HOST01", role="server",
                     ports=[trc.port(22, service="ssh", product="OpenSSH 8.9p1")])
    finding = {"rule": "vuln-kev-confirmed", "severity": "critical",
               "title": "Known-exploited CVE (CISA KEV) confirmed", "action": "Patch.",
               "devices": [{"id": "192.0.2.10", "name": "HOST01"}]}
    row = {"device": "192.0.2.10", "port": 22, "cve": "CVE-2099-0001", "cvss": 9.8, "kev": True,
           "confidence": "distro", "status": "vulnerable", "source": "oval", "epss": 0.1,
           "nuclei_hint": False, "cvss_version": "3.1"}
    files = {"inventory.json": [dev],
             "findings.json": {"findings": [finding], "rule_errors": []},
             "vulns.json": {"knowledge_base": {"nvd": "2026-11-14", "kev": "2026-11-14", "epss": "2026-11-14",
                                              "line": "KB"}, "vulns": [row], "ruled_out": []}}
    ctx = build_context(trc.plant(tmp_path, artefacts=trc.run_files(files),
                                  stages={**trc.STAGES, "vulns": trc.StageState(state="done")}), site, trc.NOW)
    assert [i["key"] for i in ctx["plan"]["items"]] == ["f:vuln-kev-confirmed", "v:OpenSSH 8.9p1"]
    assert ctx["plan"]["kev_fixes"] == 2                       # two fix lines
    assert ctx["plan"]["kev"] == 1                            # one CVE on one device
    g = next(x for x in ctx["glance"] if x["key"] == "kev")
    assert g["value"] == 1
    assert "once per device" in g["means"]
