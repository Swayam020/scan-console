"""Task 2: every checked CVE, kept, with its tier beside it.

The report context gains `TIERS`, `tier()` and the `tiers` / `checked` / `ruled_out_recorded` /
`hosts` keys of `vulns_context`, and `summary_point` leads with the tiers when the run recorded
them. Nothing moves: every key the context returns today is still returned with today's value, a
`possible` or `ruled_out` row never enters an existing table or the cards, and a run whose
`vulns.json` has no `ruled_out` key reads as "not recorded", never as zero.

Tier rules (docs/superpowers/plans/2026-11-16-vuln-tiers.md): `confirmed` is a distro or
authenticated row (vulnerable or no-fix), `likely` a banner row still vulnerable, `possible` a
"distro-patched, unverified" row, `ruled_out` a "fixed by distro backport" row — which arrives
through the separate `ruled_out` argument, the way `scanengine.vulns.load_ruled_out` reads it.

Synthetic data only: RFC 5737 addresses, invented products and CVE ids.
"""
import pytest

import test_report_context as trc
from scanengine.report import build_context
from scanengine.report_vulns import POSSIBLE_REASONS, TABLE_CAP, TIERS, summary_point, tier, vulns_context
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
# VULN-ACCURACY-29N: a plain banner hit is possible (version banner only), never likely
LIKELY = _row(WEB, 80, "CVE-2026-2002", 7.5, confidence="banner", source="nvd")
POSSIBLE = _row(WEB, 80, "CVE-2026-2003", 5.0, confidence="banner", status=UNVERIFIED, kev=True)
CONF2 = _row(FILE, 22, "CVE-2026-2004", 4.0, confidence="distro")
ROWS = [CONF, LIKELY, POSSIBLE, CONF2]
RULED = _ruled(FILE, 22, "CVE-2026-2005", 9.1)


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _v(rows, devices, ruled_out=None):
    return vulns_context(rows, devices, stage=None, ruled_out=ruled_out)


def _main():
    """The whole fixture, the ruled-out row recorded."""
    return _v(ROWS, DEVICES, ruled_out=[RULED])


def _bands(critical=0, high=0, medium=0, low=0, unknown=0):
    return {"critical": critical, "high": high, "medium": medium, "low": low, "unknown": unknown}


def _host(v, host_id):
    hosts = [h for h in v["hosts"]["rows"] if h["id"] == host_id]
    assert len(hosts) == 1, host_id
    return hosts[0]


# --- tier() and TIERS ------------------------------------------------------------------------------

def test_tier_reads_the_one_verdict_off_the_row():
    assert TIERS == ("confirmed", "likely", "possible", "ruled_out")
    assert tier(CONF) == "confirmed"
    assert tier(_row(WEB, 80, "CVE-2026-2006", 5.0, confidence="authenticated")) == "confirmed"
    assert tier(_row(FILE, 22, "CVE-2026-2007", 5.0, confidence="distro",
                     status=NOFIX)) == "confirmed"
    assert tier(LIKELY) == "possible"         # a banner alone is possible (VULN-ACCURACY-29N)
    assert tier(_row(WEB, 80, "CVE-2026-2008", 5.0, confidence="banner",
                     status="possible, version banner only")) == "possible"
    assert tier(POSSIBLE) == "possible"
    assert tier(RULED) == "ruled_out"


# --- the tier counts, checked and the severity bands ----------------------------------------------

def test_the_tiers_count_every_checked_cve_once_across_both_files():
    v = _main()
    assert v["checked"] == 5                     # both files, all four tiers
    assert {t: b["count"] for t, b in v["tiers"].items()} == {
        "confirmed": 2, "likely": 0, "possible": 2, "ruled_out": 1}


def test_each_tier_carries_its_own_severity_bands_over_the_five_bands():
    assert _main()["tiers"] == {
        "confirmed": {"count": 2, "by_severity": _bands(critical=1, medium=1)},
        "likely": {"count": 0, "by_severity": _bands()},
        "possible": {"count": 2, "by_severity": _bands(high=1, medium=1)},
        "ruled_out": {"count": 1, "by_severity": _bands(critical=1)}}


def test_a_ruled_out_row_never_enters_an_existing_table():
    """by_cve, the cards and the totals stay the run's own rows: a ruled-out CVE is no
    vulnerability, so it rides in none of them and joins no total."""
    v = _main()
    assert [g["cve"] for g in v["by_cve"]["rows"]] == ["CVE-2026-2001", "CVE-2026-2004"]
    assert v["cards"]["worst_cve"]["cve"] == "CVE-2026-2001"
    assert v["total"] == 4 and v["shown"] == 2   # the ruled-out row is not one of the run's rows


# --- hosts, services and row order ----------------------------------------------------------------

def test_hosts_carry_their_services_rows_and_groups_exactly():
    v = _main()
    assert v["hosts"]["more"] == 0
    assert [(h["id"], h["name"], h["kev"], h["counts"]) for h in v["hosts"]["rows"]] == [
        # the KEV-carrying host first, whatever the CVSSs of the other one
        # the KEV badge counts confirmed and likely rows: the possible KEV row (2003) no longer gives it
        (WEB, "WEB01", 1, {"confirmed": 1, "likely": 0, "possible": 2, "ruled_out": 0}),
        (FILE, "FILE02", 0, {"confirmed": 1, "likely": 0, "possible": 0, "ruled_out": 1})]
    # ONE-LIST #11 adds the per-host cap count, 0 here
    assert set(v["hosts"]["rows"][0]) == {"id", "name", "kev", "counts", "services", "more"}
    assert v["hosts"]["rows"][0]["more"] == 0
    web = _host(v, WEB)["services"]
    assert len(web) == 1
    assert set(web[0]) == {"port", "product", "rows", "possible", "ruled_out"}
    assert web[0]["port"] == 80 and web[0]["product"] == APACHE
    assert web[0]["rows"] == [
        {"cve": "CVE-2026-2001", "cvss": 9.8, "cvss_label": "9.8", "kev": True,
         "epss": 0.91, "tier": "confirmed", "warning": None}]   # VULN-ACCURACY-29N V4
    # the banner-only row (2002) sits in the possible group with the unverified one, each reason named
    assert web[0]["possible"] == {"count": 2, "max_cvss_label": "7.5",
                                  "kev": ["CVE-2026-2003"],
                                  "reasons": [POSSIBLE_REASONS["banner_only"],
                                              POSSIBLE_REASONS["unverified"]],
                                  "cves": ["CVE-2026-2002", "CVE-2026-2003"]}
    assert web[0]["ruled_out"] is None
    ssh = _host(v, FILE)["services"][0]
    assert ssh["port"] == 22 and ssh["product"] == SSH
    assert [r["cve"] for r in ssh["rows"]] == ["CVE-2026-2004"]
    assert ssh["possible"] is None
    # one entry per (release, fixed_version) with the ids that fix decided, and no one version for
    # the group as a whole: the OVAL row that fixed one CVE did not fix the next (review #2)
    assert ssh["ruled_out"] == {"count": 1, "fixed": [{"release": RELEASE, "fixed_version": FIXED,
                                                        "cves": ["CVE-2026-2005"]}],
                                "cves": ["CVE-2026-2005"]}
    # the appendix's own uncapped walk holds this group, once, with what decided it
    assert v["appendix_ruled"] == {"rows": [{"id": FILE, "name": "FILE02", "port": 22,
                                             "product": SSH, "ruled_out": ssh["ruled_out"]}],
                                   "more": 0}


def test_rows_inside_a_service_order_kev_then_tier_then_cvss():
    """A KEV outranks any tier and any CVSS; inside the KEV group the tier order stands, not the
    score (a confirmed 4.0 before a likely 5.0); only then does CVSS break ties."""
    rows = [_row(WEB, 80, "CVE-2026-4001", 4.0, confidence="distro", kev=True),
            _row(WEB, 80, "CVE-2026-4002", 9.9, confidence="distro", kev=True),
            _row(WEB, 80, "CVE-2026-4003", 5.0, confidence="banner", kev=True),
            _row(WEB, 80, "CVE-2026-4004", 9.8, confidence="distro")]
    services = _v(rows, [WEB01])["hosts"]["rows"][0]["services"]
    # the banner KEV row (4003) is possible: in the group, not the rows (VULN-ACCURACY-29N)
    assert [r["cve"] for r in services[0]["rows"]] == [
        "CVE-2026-4002", "CVE-2026-4001", "CVE-2026-4004"]
    assert services[0]["possible"]["kev"] == ["CVE-2026-4003"]


def test_a_service_also_holds_a_group_for_rows_the_main_rows_are_not():
    """An unverified row is a service's possible group, not a row of its table, and a ruled-out
    row its ruled-out group: a service stands on its groups alone, with empty rows."""
    only_unverified = _v([POSSIBLE], [WEB01])
    web = _host(only_unverified, WEB)["services"][0]
    assert web["rows"] == [] and web["ruled_out"] is None
    # the host's KEV badge counts confirmed and likely rows only: a possible KEV gives none
    assert web["possible"]["count"] == 1 and _host(only_unverified, WEB)["kev"] == 0
    only_ruled = _v([_row(FILE, 22, "CVE-2026-4010", 5.0, confidence="distro")],
                    [FILE02], ruled_out=[RULED])
    ssh = _host(only_ruled, FILE)["services"][0]
    assert [r["cve"] for r in ssh["rows"]] == ["CVE-2026-4010"]
    assert ssh["possible"] is None and ssh["ruled_out"]["count"] == 1


def test_hosts_sort_by_kev_then_confirmed_then_likely_then_possible_then_id():
    hosts = [trc.device(ip, ports=[trc.port(22, product=SSH)]) for ip in
             ("192.0.2.10", "192.0.2.11", "192.0.2.12")]
    rows = [  # .10 two confirmed + one likely, .11 one of each tier, .12 one confirmed and a KEV
        _row("192.0.2.10", 22, "CVE-2026-0101", 5.0, confidence="distro"),
        _row("192.0.2.10", 22, "CVE-2026-0102", 5.0, confidence="distro"),
        _row("192.0.2.10", 22, "CVE-2026-0103", 5.0, confidence="banner"),
        _row("192.0.2.11", 22, "CVE-2026-0201", 5.0, confidence="distro"),
        _row("192.0.2.11", 22, "CVE-2026-0202", 5.0, confidence="banner"),
        _row("192.0.2.11", 22, "CVE-2026-0203", 5.0, confidence="banner", status=UNVERIFIED),
        _row("192.0.2.12", 22, "CVE-2026-0301", 5.0, confidence="distro", kev=True)]
    v = _v(rows, hosts)
    assert [h["id"] for h in v["hosts"]["rows"]] == ["192.0.2.12", "192.0.2.10", "192.0.2.11"]
    # nothing but the id separates these two: the lower id comes first
    tie = _v([_row(ip, 22, f"CVE-2026-040{n}", 5.0, confidence="distro")
              for n, ip in enumerate(("192.0.2.11", "192.0.2.10"))], hosts[:2])
    assert [h["id"] for h in tie["hosts"]["rows"]] == ["192.0.2.10", "192.0.2.11"]
    # by address, not by string: .9 before .10
    nine = [trc.device(ip, ports=[trc.port(22, product=SSH)]) for ip in ("192.0.2.10", "192.0.2.9")]
    tie = _v([_row(ip, 22, f"CVE-2026-050{n}", 5.0, confidence="distro")
              for n, ip in enumerate(("192.0.2.10", "192.0.2.9"))], nine)
    assert [h["id"] for h in tie["hosts"]["rows"]] == ["192.0.2.9", "192.0.2.10"]


def test_the_hosts_table_is_capped_like_the_other_tables():
    rows, devices = [], []
    for n in range(TABLE_CAP + 1):
        ip = f"192.0.2.{n + 1}"
        devices.append(trc.device(ip, ports=[trc.port(22, product=SSH)]))
        rows.append(_row(ip, 22, f"CVE-2026-5{n:03d}", 5.0, confidence="distro"))
    v = _v(rows, devices)
    assert len(v["hosts"]["rows"]) == TABLE_CAP and v["hosts"]["more"] == 1


# --- a run that recorded nothing, and one that ruled nothing out -----------------------------------

def test_a_run_without_the_key_reads_as_not_recorded_never_as_zero():
    v = _v(ROWS, DEVICES)                          # no ruled_out argument: an older run
    assert v["ruled_out_recorded"] is False
    assert v["checked"] == 4
    assert v["tiers"]["ruled_out"] == {"count": 0, "by_severity": _bands()}
    assert _host(v, FILE)["services"][0]["ruled_out"] is None
    assert "ruled out" not in summary_point(v)


def test_a_recorded_empty_list_is_the_run_that_ruled_nothing_out():
    v = _v(ROWS, DEVICES, ruled_out=[])
    assert v["ruled_out_recorded"] is True
    assert v["checked"] == 4 and v["tiers"]["ruled_out"]["count"] == 0
    assert "0 ruled out by distro fixes" in summary_point(v)


# --- hidden rows and the summary sentence -----------------------------------------------------------

def test_a_low_no_fix_row_is_shown_and_counted():
    """A low no-fix row is in the cards, the main tables and the tiers alike (Appendix G only lists it)."""
    nofix = _row(FILE, 22, "CVE-2026-6001", 5.0, confidence="distro", status=NOFIX)
    v = _v([CONF, nofix], DEVICES, ruled_out=[])
    assert v["shown"] == 2 and "hidden_nofix" not in v
    assert v["tiers"]["confirmed"]["count"] == 2
    assert v["tiers"]["confirmed"]["by_severity"]["medium"] == 1
    assert v["checked"] == 2


def test_the_summary_leads_with_the_tiers_when_they_were_recorded():
    point = summary_point(_main())
    assert point.startswith(
        "Checked 5 CVEs against the services found: 2 confirmed, "
        "2 possible (listed apart, not counted), 1 ruled out by distro fixes")
    # the old clauses follow, the possible one now with its reasons (VULN-ACCURACY-29N)
    assert ("2 possible, listed apart in Appendix H (1 version banner only; "
            "1 distro-patched, unverified)") in point


def test_the_summary_of_an_unrecorded_run_says_nothing_about_zero():
    point = summary_point(_v(ROWS, DEVICES))
    assert point.startswith(
        "Checked 4 CVEs against the services found: 2 confirmed, "
        "2 possible (listed apart, not counted)")
    assert "ruled out" not in point
    assert "0 confirmed" not in point and ", 0 " not in point


# --- the unchanged old keys, and the wiring through build_context -----------------------------------

OLD_KEYS = {"status", "note", "total", "shown", "unverified", "kb_as_of",
            "nothing_to_match", "devices", "kev", "totals", "cards",      # 'banner' left in NEXT 263 (always 0)
            "by_device", "by_product", "by_cve", "appendix_nofix", "appendix_unverified",
            "notices"}


def test_every_key_the_context_returned_before_is_still_returned():
    v = _main()
    assert OLD_KEYS <= set(v)
    assert {"tiers", "checked", "ruled_out_recorded", "hosts", "appendix_ruled"} <= set(v)
    assert "totals" in v and "hidden_nofix" not in v and "hide_low_nofix" not in v
    assert (v["devices"], v["kev"], v["unverified"]) == (2, 1, 2) and "banner" not in v


def _ctx(tmp_path, site, doc):
    """A planted finished run holding this vulns.json, its whole report context: the CVE section and
    the summary points it feeds."""
    return build_context(
        trc.plant(tmp_path, artefacts=trc.run_files({"vulns.json": doc}),
                  stages={**trc.STAGES, "vulns": StageState(state="done")}), site, trc.NOW)


def test_build_context_passes_the_runs_ruled_out_rows_into_the_context(tmp_path, site):
    row = _row("192.0.2.5", 22, "CVE-2026-7001", 7.5, confidence="distro")
    v = _ctx(tmp_path, site, {"vulns": [row], "ruled_out": [
        _ruled("192.0.2.5", 22, "CVE-2026-7002", 9.1)]})["vulns"]
    assert v["ruled_out_recorded"] is True
    assert v["checked"] == 2 and v["tiers"]["ruled_out"]["count"] == 1


@pytest.mark.parametrize("doc", [
    {"vulns": [_row("192.0.2.5", 22, "CVE-2026-7001", 7.5, confidence="distro")]},
    [_row("192.0.2.5", 22, "CVE-2026-7001", 7.5, confidence="distro")]])
def test_an_older_vulns_json_reads_as_not_recorded_through_the_report(tmp_path, site, doc):
    """No `ruled_out` key, or the earliest bare-array form: the section builds, the tiers are
    counted, and the run says nothing anywhere about a ruled-out count."""
    ctx = _ctx(tmp_path, site, doc)
    assert ctx["vulns"]["ruled_out_recorded"] is False
    assert ctx["vulns"]["checked"] == 1
    points = [p for p in ctx["summary_points"] if p.startswith("Checked")]
    assert points and "ruled out" not in points[0]
