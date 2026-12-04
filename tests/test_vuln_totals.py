"""One count (UI-MOVE-2 b): `vuln_totals` is the headline every reader shares: confirmed and
likely rows (a low no-fix row included), possible rows apart, ruled-out never; KEV counts rows.

Synthetic data only: RFC 5737 addresses, invented products and CVE ids."""
import pytest

import test_report_context as trc
from scanengine.report import build_context, render_annex, render_main
from scanengine.report_vulns import summary_point, vuln_totals, vulns_context
from scanengine.run import StageState
from scanengine.site import load_site
from scanengine.vulnkb.model import NOFIX, RULED_OUT, UNVERIFIED


APACHE = "Apache httpd 2.4.52"
SSH = "OpenSSH 8.9p1"
RELEASE = "jammy"
FIXED = "1:8.9p1-1ubuntu0.9"
WEB, FILE = "192.0.2.20", "192.0.2.21"


def _row(device, port, cve, cvss, *, confidence, status="vulnerable", kev=False, epss=None,
         source="oval"):
    """One vulns.json row as scanengine.vulnkb.model writes it."""
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "epss": epss,
            "confidence": confidence, "status": status, "source": source}


def _ruled(device, port, cve, cvss, *, kev=False, release=RELEASE, fixed=FIXED):
    """One ruled-out row exactly as RuledOut.to_json writes it (scanengine/vulnkb/model.py:81-84)."""
    return {"device": device, "port": port, "cve": cve, "release": release,
            "fixed_version": fixed, "cvss": cvss, "kev": kev, "epss": None,
            "cvss_version": "3.1", "status": RULED_OUT, "source": "oval"}


WEB01 = trc.device(WEB, netbios="WEB01", role="server",
                   ports=[trc.port(80, service="http", product=APACHE)])
FILE02 = trc.device(FILE, netbios="FILE02", role="server",
                    ports=[trc.port(22, service="ssh", product=SSH)])
DEVICES = [WEB01, FILE02]

# one row of each tier: a KEV distro hit, a plain banner hit and an unverified KEV hit on WEB01's
# Apache, a distro hit on FILE02's ssh, and one CVE the distro backport rules out on that same ssh
CONF = _row(WEB, 80, "CVE-2026-2001", 9.8, confidence="distro", kev=True, epss=0.91)
# VULN-ACCURACY-29N: a plain banner hit is tier possible (version banner only), never likely
LIKELY = _row(WEB, 80, "CVE-2026-2002", 7.5, confidence="banner", source="nvd")
POSSIBLE = _row(WEB, 80, "CVE-2026-2003", 5.0, confidence="banner", status=UNVERIFIED, kev=True)
CONF2 = _row(FILE, 22, "CVE-2026-2004", 4.0, confidence="distro")
ROWS = [CONF, LIKELY, POSSIBLE, CONF2]
RULED = _ruled(FILE, 22, "CVE-2026-2005", 9.1)


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)



def _ctx(tmp_path, site, doc):
    """A planted finished run holding this vulns.json, its whole report context: the CVE section and
    the summary points it feeds."""
    return build_context(
        trc.plant(tmp_path, artefacts=trc.run_files({"vulns.json": doc}),
                  stages={**trc.STAGES, "vulns": StageState(state="done")}), site, trc.NOW)


LOW_NOFIX = _row(FILE, 22, "CVE-2026-2006", 5.5, confidence="distro", status=NOFIX)


def test_headline_is_confirmed_plus_likely_possible_apart_ruled_out_never():
    t = vuln_totals(ROWS, DEVICES, [RULED])
    assert t == {"devices_found": 2, "devices_matched": 2, "matches": 2, "cves": 2, "kev": 1,
                 "likely": 0, "by_severity": {"critical": 1, "high": 0, "medium": 1, "low": 0, "unknown": 0},
                 "possible": 2, "possible_kev": 1, "ruled_out": 1}


def test_a_low_no_fix_row_is_in_the_headline():
    t = vuln_totals(ROWS + [LOW_NOFIX], DEVICES, [RULED])
    assert (t["matches"], t["by_severity"]["medium"]) == (3, 2)


KEV_A = _row(WEB, 80, "CVE-2026-2101", 9.0, confidence="distro", kev=True)
KEV_B = _row(FILE, 22, "CVE-2026-2101", 9.0, confidence="distro", kev=True)


def test_kev_counts_rows_not_ids():
    t = vuln_totals([KEV_A, KEV_B], DEVICES, [])
    assert (t["kev"], t["cves"], t["matches"]) == (2, 1, 2)


def test_summary_counts_kev_rows():
    point = summary_point(vulns_context([KEV_A, KEV_B], DEVICES, StageState(state="done", counts={}), ruled_out=[]))
    assert "2 CVEs matched on 2 devices (2 known-exploited matches)" in point


def test_the_host_kev_badge_is_confirmed_plus_likely_only():
    v = vulns_context(ROWS, DEVICES, stage=None, ruled_out=[RULED])
    assert next(h for h in v["hosts"]["rows"] if h["id"] == WEB)["kev"] == 1   # POSSIBLE's KEV is not counted


def test_not_recorded_ruled_out_is_none_not_zero():
    assert vuln_totals(ROWS, DEVICES, None)["ruled_out"] is None


def test_a_ruled_out_status_row_inside_rows_counts_nowhere():
    t = vuln_totals(ROWS + [dict(RULED)], DEVICES, [])
    assert (t["matches"], t["possible"]) == (2, 2)
    assert t["ruled_out"] == 1
    assert vuln_totals(ROWS + [dict(RULED)], DEVICES, None)["ruled_out"] == 1


def test_the_context_reads_its_counts_from_totals():
    v = vulns_context(ROWS + [LOW_NOFIX], DEVICES, stage=None, ruled_out=[RULED])
    assert v["totals"] == vuln_totals(ROWS + [LOW_NOFIX], DEVICES, [RULED])
    assert (v["shown"], v["devices"], v["kev"], v["unverified"]) == (3, 2, 1, 2) and "banner" not in v   # NEXT 263
    assert v["tiers"]["confirmed"]["count"] + v["tiers"]["likely"]["count"] == v["totals"]["matches"]
    assert v["tiers"]["likely"]["count"] == v["totals"]["likely"]           # NEXT 263: one tier() count
    assert v["tiers"]["possible"]["count"] == v["totals"]["possible"]
    assert "hidden_nofix" not in v and "hide_low_nofix" not in v
    assert all("hidden_low_nofix" not in h for h in v["hosts"]["rows"])


def test_appendix_g_rows_are_also_in_the_totals_once():
    unknown = _row(FILE, 22, "CVE-2026-2007", None, confidence="distro", status=NOFIX)
    v = vulns_context(ROWS + [LOW_NOFIX, unknown], DEVICES, stage=None, ruled_out=[RULED])
    assert [r["cve"] for r in v["appendix_nofix"]["rows"]] == ["CVE-2026-2006", "CVE-2026-2007"]
    assert v["totals"]["matches"] == 4 and v["totals"]["by_severity"]["unknown"] == 1
    assert any(r["cve"] == "CVE-2026-2006" for r in v["by_cve"]["rows"])


def test_appendix_g_says_its_rows_are_counted_and_never_names_the_key(tmp_path, site):
    ctx = _ctx(tmp_path, site, {"vulns": ROWS + [LOW_NOFIX], "ruled_out": [RULED]})
    annex, main = render_annex(ctx), render_main(ctx)
    g = annex[annex.index('<section id="annex-g"'):]
    g = g[:g.index("</section>")]
    assert "Appendix G" in g and "Ubuntu CVEs with no fix released" in g
    assert "Every row here is also counted in section 2b and in every total" in g
    assert "hide_low_nofix" not in annex + main and "below CVSS 7" not in annex + main
