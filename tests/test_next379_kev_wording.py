"""NEXT 379 (KEV wording follow-ups from the NEXT 354 reviews and NEXT 374 SHOULD-2; addresses RFC 5737):
1. per-CVE banner drop: a web-template-kev item covers a device's banner-only KEV finding only when it names that device's
   banner KEV CVEs; another CVE is another flaw (report_plan.py; plan.js twin in the parity test)
4. webkev: the item's wording holds after the plan drops devices (S1): no 'these devices' over one listed device, and
   'every device named here' when all were carried
5. W4: a web_kev record whose kev is not a bool gives no finding and says the check was not done for some
6. the example exceptions file says an accepted web-template-kev / vuln-kev-confirmed line covers any CVE of that rule
7. a positive known-exploited count is shown ahead of 'not checked' (only a broken KB has both)
8. one not-checked sentence (report_vulns constants) and one annex line saying why"""
import json
import re
from pathlib import Path

import pytest

import test_report_context as trc
from scanengine import report_main, report_plan, report_vulns, webkev
from scanengine.report import build_context, render_annex, render_main
from scanengine.run import StageState
from scanengine.site import load_site

REPO = Path(__file__).resolve().parents[1]
D1, D2 = "192.0.2.10", "192.0.2.21"
NO_LIST = {"line": "NVD 2026-11-30", "nvd": "2026-11-30"}
WITH_LIST = {"line": "NVD 2026-11-30, KEV 2026-11-30", "nvd": "2026-11-30", "kev": "2026-11-30"}


# --- 1. per-CVE banner drop --------------------------------------------------------------------

def _banner_row(dev, cve, kev=True):
    return {"device": dev, "port": 80, "cve": cve, "cvss": 9.8, "kev": kev, "confidence": "banner",
            "status": "possible, version banner only", "source": "banner"}


def _confirmed_row(dev, cve, kev=False):
    return {"device": dev, "port": 80, "cve": cve, "cvss": 5.0, "kev": kev, "confidence": "distro", "status": "vulnerable",
            "source": "oval"}


def _banner_finding(devs):
    return {"rule": "vuln-kev-banner", "severity": "medium", "title": "banner", "action": "x",
            "devices": [{"id": d, "name": d} for d in devs]}


def _web(devs, cve):
    return {"rule": webkev.RULE, "cve": cve, "severity": "high", "title": cve, "action": "x",
            "devices": [{"id": d, "name": d} for d in devs]}


def _plan(findings, rows, devs=(D1, D2)):
    view = [{"id": d, "ips": [d], "names": {}, "ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "",
                                                          "version": ""}]} for d in devs]
    return report_plan.build_plan(view, findings, rows)


def _keys(plan):
    return sorted(i.key for i in plan.items if i.kev)


def test_a_web_hit_on_another_cve_keeps_the_banner_item():
    """Banner CVE-Y + web CVE-X on one device: two flaws, two known-exploited items (was one: the banner item was dropped)."""
    plan = _plan([_banner_finding([D1]), _web([D1], "CVE-2099-0002")], [_banner_row(D1, "CVE-2099-0001")])
    assert _keys(plan) == ["f:vuln-kev-banner", "f:web-template-kev:CVE-2099-0002"]
    # NEXT 641a r4: web-template-kev is confirmed-tier (k=1); vuln-kev-banner is possible (kp=1)
    assert report_plan.kev_fixes(plan.items) + report_plan.kev_held(plan.items) == 1
    assert report_plan.kev_possible(plan.items) == 1
    assert plan.kev_pairs == 2                                        # NEXT 366: two CVEs on one device


def test_a_web_hit_on_the_same_cve_still_drops_the_banner_item():
    plan = _plan([_banner_finding([D1]), _web([D1], "CVE-2099-0001")], [_banner_row(D1, "CVE-2099-0001")])
    assert _keys(plan) == ["f:web-template-kev:CVE-2099-0001"]


def test_a_web_hit_naming_only_one_of_two_banner_cves_keeps_the_banner_item():
    rows = [_banner_row(D1, "CVE-2099-0001"), _banner_row(D1, "CVE-2099-0003")]
    plan = _plan([_banner_finding([D1]), _web([D1], "CVE-2099-0001")], rows)
    assert "f:vuln-kev-banner" in _keys(plan)
    both = _plan([_banner_finding([D1]), _web([D1], "CVE-2099-0001"), _web([D1], "CVE-2099-0003")], rows)
    assert "f:vuln-kev-banner" not in _keys(both)


def test_a_web_hit_on_another_device_covers_nothing():
    plan = _plan([_banner_finding([D1]), _web([D2], "CVE-2099-0001")], [_banner_row(D1, "CVE-2099-0001")])
    assert "f:vuln-kev-banner" in _keys(plan)


def test_the_vuln_item_rule_is_unchanged():
    """A confirmed CVE match on the device still covers its banner-only finding (whole device: NEXT 366 owns that count)."""
    plan = _plan([_banner_finding([D1])], [_banner_row(D1, "CVE-2099-0001"), _confirmed_row(D1, "CVE-2099-0009")])
    assert "f:vuln-kev-banner" not in [i.key for i in plan.items]


# --- 4. webkev wording after the S1 drop ---------------------------------------------------------

IPS = {D1: {D1}, D2: {D2}}


def _action(rows):
    return webkev._finding("CVE-2099-0001", {"kev": True, "cvss": 9.8}, rows, IPS, {})["action"]


def test_two_devices_read_each_device_named_here_never_these_devices():
    a = _action([{"ip": D1, "severity": "high"}, {"ip": D2, "severity": "high"}])
    assert "matched on each device named here" in a and "these devices" not in a


def test_one_device_keeps_this_device():
    assert "matched on this device" in _action([{"ip": D1, "severity": "high"}])


def test_every_device_carried_reads_every_device_named_here():
    a = _action([{"ip": D1, "severity": "high", "carried_from": "x"}, {"ip": D2, "severity": "high", "carried_from": "x"}])
    assert "On every device named here this was" in a and "of the devices this check matched on" not in a
    some = _action([{"ip": D1, "severity": "high", "carried_from": "x"}, {"ip": D2, "severity": "high"}])
    assert f"On {D1} this was" in some


# --- 5. W4: a non-bool kev in a web_kev record ---------------------------------------------------

@pytest.mark.parametrize("kev", ["yes", 1, None, [True]])
def test_a_web_kev_record_whose_kev_is_not_a_bool_gives_no_finding(tmp_path, kev):
    line = {"template-id": "t", "ip": D1, "port": "80",
            "info": {"severity": "high", "classification": {"cve-id": ["CVE-2099-0001"]}}}
    (tmp_path / "nuclei.jsonl").write_text(json.dumps(line) + "\n")
    devices = [{"id": D1, "ips": [D1], "names": {}}]
    kb = {"kev": "2026-11-10", "web_kev": {"CVE-2099-0001": {"kev": kev, "cvss": 9.8}}}
    assert webkev.apply([], devices, tmp_path, kb) == ([], [webkev.NOT_DONE_SOME])


# --- 6. exceptions docs --------------------------------------------------------------------------

def test_the_example_exceptions_file_says_a_kev_rule_line_covers_every_cve_of_that_rule():
    text = (REPO / "sites" / "example" / "exceptions.yml").read_text()
    assert "web-template-kev" in text and "vuln-kev-confirmed" in text and "any CVE" in text


# --- 7. a positive count ahead of 'not checked' --------------------------------------------------

def _v(rows, kev_unlisted):
    return report_vulns.vulns_context(rows, [], stage=None, kev_unlisted=kev_unlisted)


def test_the_summary_point_shows_a_positive_count_even_without_the_list():
    rows = [_confirmed_row(D1, "CVE-2099-0001", kev=True), _confirmed_row(D1, "CVE-2099-0002")]
    point = report_vulns.summary_point(_v(rows, True))
    assert "(1 known-exploited match)" in point and report_vulns.KEV_NOT_CHECKED not in point
    zero = report_vulns.summary_point(_v([_confirmed_row(D1, "CVE-2099-0002")], True))
    assert f"({report_vulns.KEV_NOT_CHECKED_LINE})" in zero


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _ctx(tmp_path, site, kb, rows, findings=None):
    doc = {"vulns": rows, "ruled_out": [], "knowledge_base": kb}
    files = {"vulns.json": doc}
    if findings is not None:
        files["findings.json"] = {"findings": findings, "rule_errors": []}
    return build_context(trc.plant(tmp_path, artefacts=trc.run_files(files),
                                   stages={**trc.STAGES, "vulns": StageState(state="done")}), site, trc.NOW)


def _kev_finding():
    return {"rule": "vuln-kev-confirmed", "severity": "critical", "title": "Known-exploited CVE confirmed", "action": "Patch.",
            "devices": [{"id": "192.0.2.5", "name": "192.0.2.5"}]}


def test_the_glance_shows_a_positive_plan_count_even_without_the_list(tmp_path, site):
    row = {**_confirmed_row("192.0.2.5", "CVE-2099-0001", kev=True), "port": 22}
    ctx = _ctx(tmp_path, site, NO_LIST, [row], findings=[_kev_finding()])
    plan = ctx["plan"]
    assert plan["kev"] and plan["kev_unlisted"] is False
    g = next(x for x in report_main.glance_of(ctx["kpis"], plan, ctx["network"]) if x["key"] == "kev")
    assert g["value"] == plan["kev"] and g["word"] is None


def test_the_glance_says_not_checked_when_the_count_is_zero(tmp_path, site):
    ctx = _ctx(tmp_path, site, NO_LIST, [{**_confirmed_row("192.0.2.5", "CVE-2099-0002"), "port": 22}])
    assert ctx["plan"]["kev"] == 0 and ctx["plan"]["kev_unlisted"] is True


# --- 8. one sentence and the annex line ----------------------------------------------------------

def test_one_reason_constant_reaches_every_python_and_template_sentence():
    reason = report_vulns.KEV_MISSING_REASON
    assert report_main.KEV_MISSING_WORDS == f"Not checked: {reason}"
    assert report_vulns.KEV_NOT_CHECKED_LINE == f"known-exploited {report_vulns.KEV_NOT_CHECKED}: {reason}"
    hand = []
    for path in [*(REPO / "scanengine").glob("*.py"), *(REPO / "scanengine" / "templates").glob("*.html"),
                 *(REPO / "app").glob("*.py"), *(REPO / "app" / "templates").glob("*.html")]:
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if re.search(r"CISA (known-exploited )?list loaded", line) and "KEV_MISSING_REASON = " not in line:
                hand.append(f"{path.name}:{n}")
    assert hand == [], hand


def _rows():
    return [_confirmed_row("192.0.2.5", "CVE-2099-0001", kev=False)]


def test_the_worst_cve_uses_the_one_line(tmp_path, site):
    html = render_main(_ctx(tmp_path, site, NO_LIST, _rows()))
    assert report_vulns.KEV_NOT_CHECKED_LINE in html


@pytest.mark.parametrize("kb, shown", [(NO_LIST, True), (WITH_LIST, False)])
def test_the_annex_says_why_its_kev_cells_read_not_checked(tmp_path, site, kb, shown):
    html = render_annex(_ctx(tmp_path, site, kb, _rows()))
    assert (report_vulns.KEV_ANNEX_NOTE in html) is shown
    if shown:
        assert html.count(report_vulns.KEV_ANNEX_NOTE) == 1
