"""NEXT 509 (4 Dec scan check, D6): one definition per number, with the difference named in a line.

Made-up data only (RFC 5737). The shapes that made the report disagree with itself:
- 18 fragile devices, 11 of them with a finding. The area line in "Your network" counts only the
  7 with no finding as "left alone"; the KPI and the "Left alone on purpose" panel count all 18.
  run.json's auto_fragile_count is 19 ADDRESSES (one device has two), and versions' fragile_skipped
  is 17 ADDRESSES (two had no open port). Devices are not addresses.
- 13 open problems (11 rule findings + 2 software fixes) against 12 findings from the scan's rules
  (11 in the plan + 1 information-only finding).
- the management-points severity line dropped High; it now names every level.
"""
import re
from html import unescape
from pathlib import Path

import pytest

import test_report_context as trc
from scanengine.report import _summary_points, build_context, render_main
from scanengine.run import RunState, StageState
from scanengine.site import load_site

KB = {"line": "NVD 2026-11-30, KEV 2026-11-30", "nvd": "2026-11-30", "kev": "2026-11-30"}


def _vuln(device, port, cve, cvss):
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": False, "epss": 0.2,
            "confidence": "distro", "status": "vulnerable", "source": "oval"}


def _finding(rule, severity, title, device, name):
    return {"rule": rule, "severity": severity, "title": title, "action": "Fix it.",
            "devices": [{"id": device, "name": name}]}


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def _section(page: str, sid: str) -> str:
    m = re.search(rf'<section[^>]*id="{sid}".*?(?=<section|</body>)', page, re.S)
    assert m, sid
    return m.group(0)


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _run(tmp_path, *, partly=False, versions="done", agree=False, duplicate=False):
    """18 whole fragile devices (11 with a finding), 1 info finding, 2 software fixes.

    With partly=True: 7 whole fragile devices + 11 devices with one of two addresses fragile.
    versions=None is the quick shape (no versions stage); versions="failed" is a failed step.
    agree=True drops the info finding and the software fixes: 11 findings = 11 open problems.
    duplicate=True adds a second finding under an existing rule key (one plan item, two findings).
    """
    devs, auto, findings = [], {}, []
    whole = 7 if partly else 18
    for i in range(whole):
        ip = f"192.0.2.{10 + i}"
        devs.append(trc.device(ip, netbios=f"F{i:02}", role="camera", fragile=True))
        auto[ip] = {"signature": "camera", "why": "camera ports"}
    if partly:
        for i in range(11):
            a, b = f"192.0.2.{30 + i}", f"192.0.2.{60 + i}"
            devs.append(trc.device(a, ips=[a, b], netbios=f"P{i:02}", role="camera", fragile=True))
            auto[b] = {"signature": "camera", "why": "camera ports"}
    # one extra scanner-judged address on a whole fragile device: 19 auto addresses, 18 devices
    extra = "192.0.2.200"
    devs[0]["ips"].append(extra)
    auto[extra] = {"signature": "camera", "why": "camera ports"}
    for i in range(4):
        devs.append(trc.device(f"192.0.2.{100 + i}", netbios=f"N{i}", role="workstation",
                               ports=[trc.port(22, service="ssh", product="OpenSSH 9.6"),
                                      trc.port(443, service="https", product="nginx 1.18.0")]))
    # 11 findings on fragile devices: 7 medium, 3 low, 1 high; the 7 without one are the
    # "left alone" bucket of the area line. One info finding on a normal device.
    for i in range(11):
        sev = "medium" if i < 7 else "low" if i < 10 else "high"
        findings.append(_finding(f"cam-{i}", sev, f"Camera issue {i}", f"192.0.2.{10 + i}", f"F{i:02}"))
    if not agree:
        findings.append(_finding("web-panel", "info", "Web panel exposed", "192.0.2.100", "N0"))
    if duplicate:
        # same rule key, another device: build_plan merges them into one plan item
        findings.append(_finding("cam-0", "medium", "Camera issue 0", "192.0.2.101", "N1"))
    rows = [] if agree else [_vuln("192.0.2.100", 22, "CVE-2026-3001", 9.8),
                             _vuln("192.0.2.101", 443, "CVE-2026-3002", 7.5)]
    ports = {ip: [{"port": 80, "proto": "tcp"}] for ip in auto if ip not in ("192.0.2.60", "192.0.2.61")}
    artefacts = trc.run_files({
        "inventory.json": devs,
        "findings.json": {"findings": findings, "rule_errors": []},
        "vulns.json": {"vulns": rows, "ruled_out": [], "knowledge_base": KB},
        "ports.json": ports,
    })
    stages = dict(trc.STAGES)
    stages["ports"] = StageState(state="done", counts={"auto_fragile_count": len(auto)})
    if versions is None:
        stages.pop("versions", None)          # the quick profile has no versions step
    elif versions == "failed":
        stages["versions"] = StageState(state="failed", reason="the version scanner gave up")
    else:
        stages["versions"] = StageState(state="done", counts={"probed": 4, "fragile_skipped": 17})
    stages["vulns"] = StageState(state="done")
    run_dir = trc.plant(tmp_path, artefacts=artefacts, stages=stages)
    state = RunState.load(run_dir)
    state.auto_fragile = auto
    state.save(run_dir)
    return build_context(run_dir, load_site(trc.SITE, root=tmp_path), trc.NOW)


def test_the_area_line_and_the_kpi_name_the_same_fragile_devices(tmp_path, site):
    ctx = _run(tmp_path)
    assert ctx["kpis"]["fragile"] == 18
    assert len(ctx["network"]["fragile"]) == 18
    assert [g["value"] for g in ctx["glance"] if g["key"] == "fragile"] == [18]
    area = ctx["network"]["areas"][0]
    assert (area["fragile_total"], area["fragile_with_level"], area["fragile_no_level"]) == (18, 11, 7)
    assert "7 left alone" in _text(render_main(ctx)).split("Your network", 1)[1].split("Device Address", 1)[0]
    note = area["fragile_note"]
    assert "11 of the 18 fragile devices" in note and "counted at that level above" in note
    assert "7 had no finding" in note


def test_the_left_alone_panel_and_the_glance_figure_explain_the_difference(tmp_path, site):
    ctx = _run(tmp_path)
    page = render_main(ctx)
    panel = _section(page, "network")
    assert "11 of these 18 devices have a finding and are counted at that level" in _text(panel)
    glance = next(g for g in ctx["glance"] if g["key"] == "fragile")
    assert ("18 wholly fragile devices (every address left alone): 11 with a finding, counted at that "
            "level in Your network; 7 with none.") in glance["means"]
    # the "What it did not check" list keeps the whole-device count and names the partly ones apart
    assert "18 wholly fragile devices: left alone on purpose" in _text(_section(page, "glance"))


def test_partly_fragile_devices_are_named_apart_from_whole_ones(tmp_path, site):
    ctx = _run(tmp_path, partly=True)
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["partly_fragile"], ctx["kpis"]["partly_left"]) == (7, 11, 11)
    assert len(ctx["network"]["fragile"]) == 7
    glance = next(g for g in ctx["glance"] if g["key"] == "fragile")
    assert glance["value"] == 7
    assert ("11 more devices have a fragile address but are not wholly fragile; the fragile rule did "
            "not hold back their other addresses.") in glance["means"]
    assert ("11 more devices have a fragile address but are not wholly fragile; the fragile rule did "
            "not hold back their other addresses.") in _text(_section(render_main(ctx), "glance"))
    lines = ctx["fragile_counts"]
    assert "7 fragile devices found in this run with every address left alone" in lines[0]
    assert "11 more devices with only some addresses left alone (11 addresses)" in lines[0]


def test_open_problems_and_findings_name_their_units(tmp_path, site):
    ctx = _run(tmp_path)
    assert ctx["plan"]["count"] == 13                     # 11 rule findings + 2 software fixes
    assert len(ctx["findings"]) == 12                     # 11 in the plan + 1 information only
    assert ctx["plan"]["counts"] == {"fixes": 13, "rule_fixes": 11, "software_fixes": 2,
                                      "findings": 12, "info_findings": 1, "covered_findings": 0,
                                      "merged_findings": 0}
    line = ctx["plan"]["count_line"]
    assert "13 open problems: 11 from this scan's rules and 2 software fixes" in line
    assert "12 findings from this scan's rules" in line and "1 information-only finding" in line
    assert ctx["plan"]["count_short"] == "11 from the scan's rules and 2 software fixes"
    page = render_main(ctx)
    assert "13 open problems: 11 from this scan's rules and 2 software fixes" in _text(_section(page, "cover"))
    assert "12 findings from this scan's rules" in _text(_section(page, "findings"))


def test_when_the_two_counts_agree_the_cover_keeps_its_plain_label(tmp_path, site):
    """Minor 1 (r1): no "11 from the scan's rules and 0 software fixes" in the narrow cover cell."""
    ctx = _run(tmp_path, agree=True)
    assert ctx["plan"]["count"] == len(ctx["findings"]) == 11
    assert ctx["plan"]["count_differs"] is False
    assert ctx["plan"]["count_short"] is None
    cover = _text(_section(render_main(ctx), "cover"))
    assert re.search(r"11 open problems \d+ known-exploited CVEs", cover)
    assert "from the scan's rules and" not in cover


def test_a_duplicate_rule_finding_is_not_called_covered_by_a_software_fix(tmp_path, site):
    """Minor 2 (r1): two findings under one rule key are ONE plan item, not one "covered" finding."""
    ctx = _run(tmp_path, agree=True, duplicate=True)
    assert ctx["plan"]["count"] == 11                  # 11 rule items, 0 software fixes
    assert len(ctx["findings"]) == 12                  # one rule fired twice, under one key
    assert ctx["plan"]["counts"]["rule_fixes"] == 11
    assert ctx["plan"]["counts"]["covered_findings"] == 0
    assert ctx["plan"]["counts"]["merged_findings"] == 1
    line = ctx["plan"]["count_line"]
    assert "12 findings from this scan's rules" in line
    assert "covered by a software fix" not in line
    assert ("1 finding is on a fix line shared with another finding from this scan's rules") in line


@pytest.mark.parametrize("versions", [None, "failed"])
def test_the_partly_line_never_claims_the_other_addresses_were_checked(tmp_path, site, versions):
    """Minor 3 (r1): a quick profile (no versions stage) and a failed versions step probe nothing."""
    ctx = _run(tmp_path, partly=True, versions=versions)
    glance = next(g for g in ctx["glance"] if g["key"] == "fragile")
    assert ("11 more devices have a fragile address but are not wholly fragile; the fragile rule did "
            "not hold back their other addresses.") in glance["means"]
    assert "were checked" not in glance["means"]


def test_the_stage_counts_are_addresses_not_devices(tmp_path, site):
    from scanengine.report import COUNT_LABELS
    ctx = _run(tmp_path)
    lines = ctx["fragile_counts"]
    assert "18 fragile devices found in this run with every address left alone" in lines[0]
    assert "19 addresses judged fragile by the scanner" in lines[1]
    # NEXT 581 (SF7): the versions step's count is the stage table's own; it is not repeated here.
    assert not any("skipped by the versions step" in line for line in lines)
    assert "Addresses are not devices: one device can have several addresses." in lines
    # NEXT 581 (SF6): the versions step skips fragile ADDRESSES; the label must say so.
    assert COUNT_LABELS["fragile_skipped"] == ("fragile address skipped", "fragile addresses skipped")
    page = _text(render_main(ctx))
    assert "19 addresses judged fragile by the scanner" in page
    assert "17 fragile addresses skipped" in page
    assert "fragile devices skipped" not in page
    # our own new lines never name the raw run.json keys (the stage table's raw key=value dump is D4's item)
    block = page[page.index("What the fragile counts mean"):]
    assert "skipped by the versions step" not in block
    assert "auto_fragile" not in block and "fragile_skipped" not in block


def test_the_management_point_line_names_every_level(tmp_path, site):
    ctx = _run(tmp_path)
    # NEXT 581 (defect 7): with a plan, the sentence counts the plan's items (the bar's own source),
    # not the findings: 11 rule findings + 2 software fixes = 13, one critical + two high among them.
    assert "13 open problems: 1 critical, 2 high, 7 medium, 3 low." in ctx["summary_points"]
    kpis = {"findings_by_severity": {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5},
            "agents": {"checked": False}, "devices": 0, "alerts_from_scan": None}
    assert _summary_points([], kpis, False)[0] == "1 critical, 2 high, 3 medium, 4 low, 5 info findings"


def test_no_fragile_devices_adds_no_count_line(tmp_path, site):
    devs = [trc.device("192.0.2.100", netbios="N0", role="workstation")]
    ctx = trc.build_ctx(tmp_path, site, over={"inventory.json": devs,
                                              "findings.json": {"findings": [], "rule_errors": []}})
    assert ctx["network"]["areas"][0]["fragile_note"] is None
    assert ctx["fragile_counts"] == []
    assert "What the fragile counts mean" not in render_main(ctx)


ATLAS = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "dash" / "atlas" / "main.js"


def _line(js, start):
    i = js.index(start)
    return js[i:js.index("\n", i)]


def test_the_atlas_explains_its_left_alone_number_in_visible_words():
    """The card's words are in the shipped JS, and its real FRAGILE_SPLIT line runs in node."""
    import test_ui_settings_static as sts
    from test_uip_a3_one_stop_source_node import _node

    src = ATLAS.read_text()
    split = _line(src, "const FRAGILE_SPLIT = ")
    frag_split = _line(src, "    const fragSplit = ")
    assert "set(hud.key, `<b class=\"at-head\">${esc(head)}</b>${nums}${fragSplit}`)" in src
    css = (ATLAS.parent / "style.css").read_text()
    assert ".at-key .at-frag-split { margin: 10px 0 0; color: var(--steel); font-size: 12.5px; line-height: 1.4; }" in css
    if sts.NODE is None:
        pytest.skip("no node on this VM: the wording is pinned above; node runs it elsewhere")
    out = _node(f"""
const esc = (s) => s;
{split}
const nFrag = 18, fragFinding = 11;
{frag_split}
console.log(JSON.stringify({{ text: fragSplit.replace(/<[^>]+>/g, '') }}));""")
    assert out["text"] == ("18 fragile devices left alone on purpose: 11 with a finding, "
                           "counted at that level above; 7 with no finding.")
    # no fragile device with a finding: no split line at all
    out = _node(f"""
const esc = (s) => s;
{split}
const nFrag = 7, fragFinding = 0;
{frag_split}
console.log(JSON.stringify({{ text: fragSplit }}));""")
    assert out["text"] == ""