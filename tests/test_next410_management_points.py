"""NEXT 410 (pen check of a 1 Dec office run): "Three points for the management meeting" (report-main.html prints
summary_points[:3]) left out the top High, a known-vulnerability item of the Fix-first plan, because the vulnerability
point was appended after the coverage lines; and it said "1 device(s)". The points now take the plan's critical and high
items first, in the plan's own order (report_plan.build_plan, the console's one plan), then the rest; every count says
its word by number. Addresses RFC 5737."""
import re

import pytest

import test_report_context as trc
from scanengine.report import build_context, render_main
from scanengine.run import StageState
from scanengine.site import load_site

DEV = "192.0.2.9"      # ADMIN in test_report_context: OpenSSH 9.6 on 22
KB = {"line": "NVD 2026-11-30, KEV 2026-11-30", "nvd": "2026-11-30", "kev": "2026-11-30"}


def _row(cve, cvss, kev=False):
    return {"device": DEV, "port": 22, "cve": cve, "cvss": cvss, "kev": kev, "epss": 0.2,
            "confidence": "distro", "status": "vulnerable", "source": "oval"}


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _ctx(tmp_path, site, rows):
    doc = {"vulns": rows, "ruled_out": [], "knowledge_base": KB}
    return build_context(trc.plant(tmp_path, artefacts=trc.run_files({"vulns.json": doc}),
                                   stages={**trc.STAGES, "vulns": StageState(state="done")}), site, trc.NOW)


def test_the_worst_plan_item_leads_the_management_points_even_a_known_vulnerability(tmp_path, site):
    ctx = _ctx(tmp_path, site, [_row("CVE-2026-3001", 9.8, kev=True), _row("CVE-2026-3002", 9.1)])
    top = [it for it in ctx["plan"]["items"] if it["level"] in ("critical", "high")]
    assert top[0]["kind"] == "vuln" and top[0]["kev"]          # the plan ranks a confirmed known-exploited fix first
    first = ctx["summary_points"][0]
    assert first.startswith(top[0]["title_raw"]) and "2 known vulnerabilities" in first and "1 device (" in first
    # the three printed points are the plan's critical/high items, in the plan's order
    assert [p.split(" on ")[0].split(":")[0] for p in ctx["summary_points"][:3]] == \
        [it["title_raw"].split(":")[0] for it in top[:3]]


def test_a_high_vulnerability_item_outranks_a_medium_line_and_is_printed(tmp_path, site):
    ctx = _ctx(tmp_path, site, [_row("CVE-2026-3003", 7.5)])
    page = render_main(ctx)
    block = page[page.index("Three points for the management meeting"):]
    block = block[:block.index("</ol>")]
    assert "known vulnerability" in block                                     # the KB High is among the three
    medium_line = next(i for i, p in enumerate(ctx["summary_points"])
                       if re.match(r"[0-9]+ open problems: [0-9]+ critical, .* medium, ", p))
    vuln = next(i for i, p in enumerate(ctx["summary_points"]) if "known vulnerability" in p)
    assert vuln < medium_line


def test_counts_say_their_word_by_number(tmp_path, site):
    ctx = trc.build_ctx(tmp_path, site)
    assert "SMB signing not required: 1 device (FILE01)" in ctx["summary_points"]
    assert "No Wazuh agent: 2 devices (CAM01, ADMIN)" in ctx["summary_points"]
    assert not any("(s)" in p for p in ctx["summary_points"])


def test_no_vulnerability_rows_keep_the_findings_order(tmp_path, site):
    ctx = trc.build_ctx(tmp_path, site)
    assert ctx["summary_points"][:3] == ["SMB signing not required: 1 device (FILE01)",
                                         "No Wazuh agent: 2 devices (CAM01, ADMIN)",
                                         "2 open problems: 1 critical, 1 high, 0 medium, 0 low."]



def test_only_critical_and_high_plan_items_lead_an_unlisted_high_finding_follows_and_a_likely_one_says_so():
    """Product r0 MUST-2: the level filter, the findings the plan does not list ("then the rest") and the likely mark."""
    from scanengine.report import _summary_points
    kpis = {"findings_by_severity": {"medium": 1, "low": 0, "info": 0}, "agents": {"checked": False}, "devices": 3,
            "alerts_from_scan": None}
    plan = [{"kind": "vuln", "level": "medium", "title_raw": "Medium Thing 1.0: 1 known vulnerability", "devices": ["A"],
             "sure": True, "key": "v:m"},
            {"kind": "vuln", "level": "high", "title_raw": "OpenSSH 9.6: 2 known vulnerabilities", "devices": ["ADMIN"],
             "sure": False, "key": "v:h"}]
    unlisted = {"rule": "smb-signing-off", "severity": "high", "title": "SMB signing not required",
                "devices": [{"id": "192.0.2.5", "name": "FILE01"}]}
    points = _summary_points([unlisted], kpis, False, plan_items=plan)
    assert points[0] == "OpenSSH 9.6: 2 known vulnerabilities on 1 device (ADMIN), not confirmed"
    assert points[1] == "SMB signing not required: 1 device (FILE01)"
    assert not any("Medium Thing" in p for p in points)
