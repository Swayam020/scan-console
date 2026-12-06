"""NEXT 168 R0 (ui-3, 30 Nov): the v2 twins of the v1 report pins that changed on feat/ui-tonight after report-v2's base
(briefs/next168/R0-carry.md rows V, B, P, Z, L, C). Each test renders the v2 main report and annex from the same context the
v1 pin builds and asserts v1's sentence, copied from templates/report.html, on the page that now holds it. Synthetic only."""
import re
from html import unescape

import pytest

import test_report_context as trc
import test_report_tiers_html as tth
from scanengine.report import build_context, render_annex, render_main
from scanengine.report_vulns import ZERO_LABEL, vulns_context
from scanengine.run import StageState
from scanengine.site import load_site
from test_report_appendix_h import _row, _web01
from test_report_render import site  # noqa: F401  (pytest fixture)
from test_report_context import checked_vulns  # noqa: E402

SCOPE_NOTE = "1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, SMB, web, TLS or SSH"
CAM2 = {**trc.CAMERA, "ips": ["192.0.2.7", "192.0.2.8"]}
PARTLY = ("On CAM01, 192.0.2.7 is fragile and was left alone (port-listed only); the fragile rule did not hold back its "
          "other address 192.0.2.8")


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def _sec(page: str, sid: str) -> str:
    m = re.search(rf'<section[^>]*id="{sid}".*?(?=<section|</body>)', page, re.S)
    assert m, sid
    return _text(m.group(0))


def _both(ctx) -> str:
    return _text(render_main(ctx) + render_annex(ctx))


def _cve_ctx(tmp_path, site, **over):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site, **over)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    return ctx


# --- V: VULN-ACCURACY-29N -------------------------------------------------------------------------------------------
def test_v1_v2_z2_the_cve_page_has_the_vuln_accuracy_key_and_possible_line(tmp_path, site):  # noqa: F811
    p5 = _sec(render_main(_cve_ctx(tmp_path, site)), "cves")
    assert "banner (not confirmed)" not in p5 and "distro-patched, unverified is a" not in p5
    assert "Listed apart and never counted here (Appendix H, each with its reason): version banner only , a match" in p5
    assert "CVSS unknown means the CVE has no CVSS score yet. CVSS 0.0: no impact rated means NVD scored the CVE 0.0" in p5
    assert "Possible: listed apart and never counted, each with its reason" in p5
    assert "the advertised upstream version is affected and the distribution has most likely patched it" not in p5


# --- B: B9 honesty --------------------------------------------------------------------------------------------------
def test_b1_b2_b3_the_glance_page_says_what_the_counts_cover(tmp_path, site):  # noqa: F811
    p2 = _sec(render_main(build_context(trc.plant(tmp_path), site, trc.NOW)), "glance")
    # NEXT 581 (SF7): the "<n> of <m> devices are fragile" share sentence is no longer repeated on p2; the
    # figure states the fact once ("wholly fragile device") and the warning that the counts cover only what
    # discovery and port listing saw stays.
    assert "1 wholly fragile device (every address left alone)" in p2
    assert "Findings at a fragile address come only from what discovery, port listing and the SIEM's agent list saw." in p2
    assert f"{SCOPE_NOTE}" not in p2
    # B3 (pen 30 Nov: OK as long as p2's note carries the sentence in full and visibly): v1's point "These counts leave out
    # what was not probed. …" is summary point 4 of this fixture and p2 prints the first 3 by design (PLAN §R1 item 6); the
    # note under the numbers is a visible paragraph carrying the warning.
    ctx = build_context(trc.plant(tmp_path / "b3"), site, trc.NOW)
    assert ctx["summary_points"].index(f"These counts leave out what was not probed. {SCOPE_NOTE}") >= 3
    assert "These counts leave out what was not probed." not in p2
    main = render_main(ctx)
    glance = re.search(r'<section[^>]*id="glance".*?(?=<section)', main, re.S).group(0)
    note = re.search(r'<p class="quiet">([^<]*Findings at a fragile address[^<]*)</p>', glance).group(1)
    assert re.sub(r"\s+", " ", note) == ("Findings at a fragile address come only from what discovery, port "
                                         "listing and the SIEM's agent list saw.")
    assert glance.index(note) > glance.index('<div class="nums">')


def test_b2_no_siem_no_siem_words(tmp_path):
    root = tmp_path / "nosiem"
    trc.make_site(root, name="none-site", siem=trc.NO_SIEM)
    p2 = _sec(render_main(trc.build_ctx(tmp_path / "r", load_site("none-site", root=root))), "glance")
    assert "Findings at a fragile address come only from what discovery and port listing saw." in p2


def test_b1_none_fragile_no_note_and_all_fragile_never_says_probed(tmp_path, site):  # noqa: F811
    none_fragile = [{**d, "fragile": False} for d in trc.DEVICES]
    ctx = _cve_ctx(tmp_path / "n", site, over={"inventory.json": none_fragile})
    out = _both(ctx)
    assert "Findings at a fragile address" not in out and "leave out" not in out
    allf = [{**d, "fragile": True} for d in trc.DEVICES]
    out = _text(render_main(trc.build_ctx(tmp_path / "all", site, over={"inventory.json": allf})))
    assert ("3 wholly fragile devices (every address left alone)" in out and
            "never probed for versions, SMB, web, TLS or SSH" in out and
            "Findings at a fragile address come only from what discovery, port listing and the SIEM's agent list saw." in out)


def test_b4_the_cve_tiers_say_they_may_leave_out_fragile_cves(tmp_path, site):  # noqa: F811
    p5 = _sec(render_main(_cve_ctx(tmp_path, site)), "cves")
    assert "The 1 fragile device was left alone (port-listed only), so these counts may leave out its CVEs." in p5


def test_b5_changes_say_newly_seen_open_never_closed(tmp_path, site):  # noqa: F811
    p7 = _sec(render_main(build_context(trc.plant(tmp_path), site, trc.NOW)), "changes")
    assert "8000 newly seen open; 80 no longer seen open" in p7
    assert not re.search(r"\b(closed|opened)\b", p7)


def test_b6_b7_the_method_page_words(tmp_path, site):  # noqa: F811
    gaps = ["nvd is 11 days old", "unconfirmed: virtualisation, os"]
    m = _sec(render_main(build_context(trc.plant(tmp_path, gaps=gaps), site, trc.NOW)), "method")
    assert "found to lack" not in m
    # r7d (SHOULD-1): main counts the gaps; the annex's Appendix J names them
    assert ("Before the run, the check of the scanning computer found 2 gaps; Appendix J of the technical annex lists them, "
            "and scan doctor --site lab prints the fix for each.") in m
    assert "nvd is 11 days old" not in m
    import test_report_auto_fragile as raf
    ctx, _ = raf.build(tmp_path / "a", auto=raf.AUTO, devices=[trc.AGENTED, trc.CAMERA, raf.flagged(trc.WORKSTATION)])
    m = _sec(render_main(ctx), "method")
    assert "reached every live host first" not in m
    assert "So discovery and port listing reached every live host that answered, before any host was judged fragile." in m


def test_b8_b9_a_stage_that_reached_no_host_says_so(tmp_path, site):  # noqa: F811
    stages = {**trc.STAGES, "smb": StageState(state="done", counts={"hosts": 0, "fingerprinted": 0}),
              "tls": StageState(state="done", counts={"targets": 2, "checked": 0}),
              "ssh": StageState(state="done", counts={"targets": 1, "checked": 1})}
    ctx = build_context(trc.plant(tmp_path, stages=stages), site, trc.NOW)
    main = render_main(ctx)
    assert re.search(r"<td>smb</td><td>done: no host to check</td>", main)
    assert re.search(r"<td>tls</td><td>done: no host to check</td>", main)
    assert re.search(r"<td>ssh</td><td>done</td>", main)
    annex = _text(render_annex(ctx))
    assert "no host with 445/tcp open answered the SMB fingerprint" not in annex
    assert "No host to check: no host reached the SMB step; 1 fragile device was left alone." in annex
    assert "No host to check: no host reached the TLS step; 1 fragile device was left alone." in annex


def test_b9_nothing_found_lines_carry_the_fragile_aside(tmp_path, site):  # noqa: F811
    ctx = build_context(trc.plant(tmp_path), site, trc.NOW)
    ctx["findings"], ctx["actions"] = [], []
    p4 = _sec(render_main(ctx), "findings")
    assert "Nothing was found: no rule matched anything in this run; 1 fragile device was left alone." in p4


# --- P: NEXT 229 / 233 ----------------------------------------------------------------------------------------------
def test_p1_p2_a_partly_fragile_device_is_named(tmp_path, site):  # noqa: F811
    ctx = _cve_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})
    main = render_main(ctx)
    p2 = _sec(main, "glance")
    assert f"{PARTLY}. Findings at a fragile address come only from what discovery, port listing and the SIEM's agent list saw." in p2
    assert "On 1 device a fragile address was left alone (named on page 2), so these counts may leave out CVEs at that address." in _sec(main, "cves")
    m = _sec(main, "method")
    assert ("On CAM01 only its fragile address 192.0.2.7 was left alone (port-listed only); the fragile rule "
            "did not hold back its other address.") in m
    smb0 = {**trc.STAGES, "smb": StageState(state="done", counts={"hosts": 0, "fingerprinted": 0})}
    ctx0 = trc.build_ctx(tmp_path / "s", site, stages=smb0, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})
    assert "No host to check: no host reached the SMB step; a fragile address on 1 device was left alone." in _both(ctx0)


def test_p4_the_scope_line_never_reads_fragile_nothing(tmp_path, site):  # noqa: F811
    (site.dir / "scope.fragile").write_text("# Fragile devices: discovery and port listing only.\n", encoding="utf-8")
    m = _sec(render_main(trc.build_ctx(tmp_path, site)), "method")
    assert "fragile nothing" not in m and "fragile: none listed by the site" in m


def test_p4_beside_the_scanners_own_count_the_pointer(tmp_path, monkeypatch):
    import test_report_auto_fragile as raf
    monkeypatch.setitem(trc.SCOPE_FILES, "scope.fragile", "# Fragile devices: none on this site.\n")
    ctx, _ = raf.build(tmp_path, auto=raf.AUTO, devices=[trc.AGENTED, {**trc.CAMERA, "fragile": False}, raf.flagged(trc.WORKSTATION)])
    m = _sec(render_main(ctx), "method")
    assert "fragile nothing" not in m
    assert "fragile: none listed by the site (the 1 host(s) the scanner judged fragile itself are counted above)." in m


# --- Z: NEXT 248 ----------------------------------------------------------------------------------------------------
def test_z1_the_worst_cve_card_says_cvss_0_0(tmp_path, site):  # noqa: F811
    zero = _row("192.0.2.20", 80, "CVE-2099-0482", 0.0, kev=True, status="vulnerable", confidence="distro")
    ctx = trc.build_ctx(tmp_path, site)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context([zero], [_web01()], stage=None)
    p5 = _sec(render_main(ctx), "cves")
    assert f"Worst CVE CVE-2099-0482 {ZERO_LABEL} ·" in p5 and "CVSS 0.0 ·" not in p5
    none = _row("192.0.2.20", 80, "CVE-2099-0483", None, status="vulnerable", confidence="distro")
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context([none], [_web01()], stage=None)
    assert "Worst CVE CVE-2099-0483 CVSS unknown ·" in _sec(render_main(ctx), "cves")


# --- L: NEXT 263 ----------------------------------------------------------------------------------------------------
def test_l1_no_banner_count_on_the_main_report():
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "scanengine" / "templates" / "report-main.html").read_text()
    assert "vulns.banner" not in src and "not_confirmed" not in src


# --- C: after-demo merges -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("flag, words", [(False, "the earlier run's version calls failed on them"),
                                         (True, "the earlier run left its version check out")])
def test_c2_the_changes_line_says_why_versions_were_not_compared(tmp_path, site, flag, words):  # noqa: F811
    ctx = build_context(trc.plant(tmp_path), site, trc.NOW)
    ctx["changes"] = {**ctx["changes"], "versions_unchecked": ["192.0.2.20"], "versions_baseline_left_out": flag}
    p7 = _sec(render_main(ctx), "changes")
    assert f"Version changes not checked, because {words}: 192.0.2.20" in p7


def test_c1_a_left_out_stage_is_named_on_the_cover_and_a_done_run_is_not(tmp_path, site):  # noqa: F811
    ctx = build_context(trc.plant(tmp_path), site, trc.NOW)
    assert "left out" not in _sec(render_main(ctx), "cover")
    ctx["meta"] = {**ctx["meta"], "left_out_stages": ["web (time budget)"]}
    assert "Partial run: web (time budget) left out" in _sec(render_main(ctx), "cover")


# --- the annex rows (V3, V4, B10, P3, C3) and the cover's date style (C4) ---------------------------------------------
def test_v3_annex_h_has_the_new_title_and_a_why_apart_cell_per_row(tmp_path, site):  # noqa: F811
    ctx = _cve_ctx(tmp_path, site)
    rows = ctx["vulns"]["appendix_unverified"]["rows"]
    assert rows and all(r.get("reason") for r in rows)
    annex = render_annex(ctx)
    h = _sec(annex, "annex-h")
    assert "Possible CVE matches, listed apart and not counted (with the reason)" in h
    head = re.search(r'<table class="grid unverified">\s*<thead>(.*?)</thead>', annex, re.S).group(1)
    assert re.findall(r"<th>([^<]+)</th>", head)[:3] == ["Device", "Port / product", "Why apart"]
    for r in rows:
        assert f"<td>{r['reason']}</td>" in annex


def test_v4_a_counted_row_with_a_warning_prints_it_beside_its_id_and_one_without_prints_none(tmp_path, site):  # noqa: F811
    warn = "a client-side flaw: the SSH client programs, not the server"
    ctx = trc.build_ctx(tmp_path, site)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context([{**tth.CONF, "warning": warn}, tth.CONF2], tth.DEVICES, stage=None, ruled_out=[])
    annex = render_annex(ctx)
    assert re.search(rf'<td class="mono">{tth.CONF["cve"]}<br><span class="quiet">{warn}</span></td>', annex)
    assert re.search(rf'<td class="mono">{tth.CONF2["cve"]}</td>', annex)


def test_b10_the_annex_services_intro_is_the_inside_scan_sentence(tmp_path, site):  # noqa: F811
    b = _sec(render_annex(build_context(trc.plant(tmp_path), site, trc.NOW)), "annex-b")
    assert "Open on your own networks as the inside scan saw them. What is open to the internet needs an outside" in b


def _no_products(devs):
    return [{**d, "ports": [{**p, "product": ""} for p in d["ports"]]} for d in devs]


@pytest.mark.parametrize("state, reason, want", [
    (None, None, "Service versions were not checked in this run: this run's profile has no version step (see the methodology)."),
    ("skipped", "needs ports", "Service versions were not checked in this run: the version step was skipped: needs ports."),
    ("skipped", None, "Service versions were not checked in this run: the version step was skipped (see the methodology)."),
    ("partial", None, "Service versions were checked on only some hosts: the step failed on some of the hosts it asked "
                      "(see the methodology); 1 fragile device was left alone. On those checked, no open port answered "
                      "with a product name."),
    ("failed", None, "Service versions were not checked in this run: the version step failed."),
    ("stopped", None, "Service versions were not checked in this run: the version step did not finish (see the methodology)."),
    ("done", None, "Nothing was found: no open port answered with a product name, so no version is evidence.")])
def test_p3_annex_b_says_why_versions_have_no_rows(tmp_path, site, state, reason, want):  # noqa: F811
    if state is None:
        st = {k: v for k, v in trc.STAGES.items() if k in ("discover", "ports", "analyse")}
    else:
        st = {**trc.STAGES, "versions": StageState(state=state, reason=reason)}
    b = _sec(render_annex(trc.build_ctx(tmp_path, site, stages=st, over={"inventory.json": _no_products(trc.DEVICES)})), "annex-b")
    assert want in b
    if state != "done":
        assert "Nothing was found" not in b.split("Exposed services")[0]


def test_c3_annex_b_names_the_hosts_a_stopped_version_step_finished(tmp_path, site):  # noqa: F811
    ctx = build_context(trc.plant(tmp_path), site, trc.NOW)
    assert ctx["appendix_versions"]
    ctx["versions_step"] = {"state": "stopped", "reason": "stopped by user", "finished": 2, "not_finished": 3}
    b = _sec(render_annex(ctx), "annex-b")
    assert "2 hosts finished before the scan stopped (those with a product or a CPE are listed); 3 were not checked." in b
    # a torn record (no counts): v1 counts the hosts the table lists, and says nothing of the ones not checked
    ctx["versions_step"] = {"state": "stopped", "reason": "stopped by user", "finished": None, "not_finished": None}
    n = len({v["id"] for v in ctx["appendix_versions"]})
    b = _sec(render_annex(ctx), "annex-b")
    assert f"{n} host{'' if n == 1 else 's'} finished before the scan stopped (those with a product or a CPE are listed)." in b
    assert "not checked" not in b.split("Exposed services")[0]
    ctx["versions_step"] = {"state": "done", "reason": None, "finished": None, "not_finished": None}
    assert "finished before the scan stopped" not in _sec(render_annex(ctx), "annex-b")


def test_c4_the_cover_prints_every_date_in_one_style(tmp_path, site):  # noqa: F811
    cover = _sec(render_main(build_context(trc.plant(tmp_path), site, trc.NOW)), "cover")
    assert re.findall(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} IST", cover)
    assert not re.search(r"\b\d{1,2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{4}\b", cover)


# --- R0 review e066a062: MUST-1 and SHOULD-2 (M5-M8) ----------------------------------------------------------------
def test_must1_the_fix_first_nothing_line_carries_the_fragile_aside(tmp_path, site):  # noqa: F811
    # the plan.ran branch (a run whose matching ran and ranked nothing); the standard fixture has no vulns step, so set it
    ctx = build_context(trc.plant(tmp_path), site, trc.NOW)
    ctx["plan"] = {**ctx["plan"], "items": [], "count": 0, "ran": True}
    p3 = _sec(render_main(ctx), "fix-first")
    assert "Nothing to fix was found; 1 fragile device was left alone. That is not a promise the network is safe" in p3
    none_fragile = [{**d, "fragile": False} for d in trc.DEVICES]
    ctx = trc.build_ctx(tmp_path / "n", site, over={"inventory.json": none_fragile})
    ctx["plan"] = {**ctx["plan"], "items": [], "count": 0, "ran": True}
    assert "Nothing to fix was found. That is not a promise" in _sec(render_main(ctx), "fix-first")


def test_m5_m6_m7_the_fragile_and_partly_lines_in_p5_and_the_annex_with_more(tmp_path, site):  # noqa: F811
    # one whole fragile device (the camera) and one with a fragile and a normal address: the partly line says "more"
    two = {**trc.WORKSTATION, "ips": ["192.0.2.9", "192.0.2.7"], "fragile": True}
    ctx = _cve_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, trc.CAMERA, two]})
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["partly_fragile"]) == (1, 1)
    frag = "The 1 fragile device was left alone (port-listed only), so these counts may leave out its CVEs."
    more = ("On 1 more device a fragile address was left alone (named on page 2), so these counts may leave out CVEs "
            "at that address.")
    p5, cve = _sec(render_main(ctx), "cves"), _sec(render_annex(ctx), "annex-cve")
    assert frag in p5 and more in p5
    assert frag in cve and more.replace("(named on page 2)", "(named on page 2 of report.pdf)") in cve   # r1b SHOULD-4 (a)


def test_m8_the_annex_cover_names_a_left_out_stage_and_a_done_run_does_not(tmp_path, site):  # noqa: F811
    ctx = build_context(trc.plant(tmp_path), site, trc.NOW)
    assert "left out" not in _sec(render_annex(ctx), "annex-cover")
    ctx["meta"] = {**ctx["meta"], "left_out_stages": ["web (time budget)"]}
    assert "Partial run: web (time budget) left out" in _sec(render_annex(ctx), "annex-cover")


# --- R1: P1's p6 half (R0 missed it): a partly fragile device is not "left alone", and its row names the address -------
def test_p1_p6_a_partly_fragile_device_is_not_counted_left_alone_and_its_row_names_the_address(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["partly_fragile"]) == (0, 1)
    # the glance figure and p6's left-alone list count whole fragile devices only, as kpis.fragile does (NEXT 229)
    assert [g["value"] for g in ctx["glance"] if g["key"] == "fragile"] == [0]
    assert ctx["network"]["fragile"] == []
    main = render_main(ctx)
    p6 = re.search(r'<section[^>]*id="network".*?(?=<section)', main, re.S).group(0)
    row = re.search(r"<tr><td><b>CAM01</b></td>.*?</tr>", p6, re.S).group(0)
    assert "Left alone" not in _text(row) and "listed fragile by this site" not in row
    assert "only its fragile address 192.0.2.7 was left alone (port-listed only)" in _text(row)
    # a device whose every address is fragile keeps the old words and count
    ctx = trc.build_ctx(tmp_path / "w", site)
    assert [g["value"] for g in ctx["glance"] if g["key"] == "fragile"] == [1] and len(ctx["network"]["fragile"]) == 1


def test_r1b_a_partly_fragile_device_in_no_fix_reads_nothing_found_in_what_was_checked():
    """r1b (review 3368759f SHOULD-1, pen: MUST): its fragile address was never probed, so nothing could be found there
    either: the device in no fix reads "Nothing found in what was checked", and a device probed on every address keeps
    the plain "Nothing found"."""
    from scanengine import report_main
    from scanengine.area_words import CHECKED
    devs = [{"id": "192.0.2.3", "ips": ["192.0.2.3", "192.0.2.7"], "fragile": True},
            {"id": "192.0.2.4", "ips": ["192.0.2.4"]}]
    net = report_main.network_of(devs, {"items": []}, (), lambda d: None, "192.0.2.0/29", vulns_word=CHECKED,
                                 partly_left={"192.0.2.3": ["192.0.2.7"]})
    rows = {r["id"]: (r["worst"], r["worst_word"]) for a in net["areas"] for r in a["devices"]}
    assert rows["192.0.2.3"] == ("nothing_partly", "Nothing found in what was checked")
    assert rows["192.0.2.4"] == ("nothing", "Nothing found")
    assert net["fragile"] == []


# --- R1 (a) (pen 30 Nov, PLAN §9b): Likely after VULN-ACCURACY, from one source string ---------------------------------
LIKELY_OLD = ("version a service shows", "version a service announces", "version the service announces")


def test_r1a_likely_is_the_product_build_read_and_banner_is_possible():
    from scanengine import report_main
    from scanengine.report_vulns import tier
    assert tier({"confidence": "product-build", "source": "vmsa", "status": "vulnerable"}) == "likely"
    assert tier({"confidence": "banner", "status": "vulnerable"}) == "possible"
    w = report_main.LIKELY_WORDS
    assert "build" in w and not any(o in w for o in LIKELY_OLD)
    assert report_main.LIKELY_MEANS.startswith("Likely, not confirmed: ") and w in report_main.LIKELY_MEANS
    assert not any(o in report_main.LIKELY_MEANS for o in LIKELY_OLD)


def test_r1a_every_likely_definition_on_the_pages_is_the_one_string(tmp_path, site):  # noqa: F811
    from scanengine import report_main
    ctx = _cve_ctx(tmp_path, site)
    main = render_main(ctx)
    w = report_main.LIKELY_WORDS
    assert f'"Likely" means {w}' in _sec(main, "fix-first")                                               # p3 side note
    assert f"likely when {w}" in _sec(main, "cves")                                                          # p5 head
    assert f"Likely : {w}" in _sec(main, "cves")                                                             # p5 tile
    for page in (main, render_annex(ctx)):
        for sentence in re.split(r"(?<=[.;])\s", _text(page)):
            if re.search(r"\blikely\b", sentence, re.I):
                assert not any(o in sentence for o in LIKELY_OLD), sentence
    # r1b (review 3368759f NIT-2, pen): the annex, read on its own, prints "Likely" and says what it means, in the one string
    assert f'"Likely" means {w}; nothing was tried against it.' in _sec(render_annex(ctx), "annex-cve")


def test_r1a_a_banner_rule_finding_says_possible_never_likely():
    from scanengine import report_main
    got = report_main.finding_means("vuln-kev-banner", "medium")
    assert report_main.BANNER_MEANS in got and report_main.LIKELY_MEANS not in got
    assert report_main.BANNER_MEANS.startswith("Possible, not confirmed: ")


def test_r1b_p3_a_banner_rule_fix_says_possible_never_likely(tmp_path, site):  # noqa: F811
    """r1b (review 3368759f SHOULD-2): under VULN-ACCURACY a banner row never puts its device into a vuln fix, so a
    vuln-kev-banner finding stays on p3 as its own fix; its line (report_main._means) says BANNER_MEANS, not the Likely words."""
    from scanengine import report_main, report_plan
    it = report_plan.Item(key="f:vuln-kev-banner", kind="finding", level="medium", sure=False, kev=True, title="", text="")
    assert report_main.BANNER_MEANS in report_main._means(it) and report_main.LIKELY_MEANS not in report_main._means(it)
    vuln = report_plan.Item(key="v:nginx 1.18.0", kind="vuln", level="high", sure=False, kev=False, title="", text="")
    assert report_main.LIKELY_MEANS in report_main._means(vuln) and report_main.BANNER_MEANS not in report_main._means(vuln)
    banner = {"rule": "vuln-kev-banner", "severity": "medium",
              "title": "Known-exploited CVE (CISA KEV) possible, version banner only: check first",
              "action": "Confirm the installed version on the host.", "devices": [{"id": "192.0.2.9", "name": "ADMIN"}]}
    ctx = trc.build_ctx(tmp_path, site, over={"findings.json": {"findings": [*trc.FINDINGS, banner], "rule_errors": []}})
    p3 = re.search(r'<section[^>]*id="fix-first".*?(?=<section)', render_main(ctx), re.S).group(0)
    row = re.search(r'<div class="fix" data-key="f:vuln-kev-banner">.*?</div></div></div>', p3, re.S).group(0)
    assert report_main.BANNER_MEANS in unescape(row) and report_main.LIKELY_MEANS not in unescape(row)


# --- R1 (b): the partly line points at page 2 --------------------------------------------------------------------------
def test_r1b_the_partly_line_says_named_on_page_2(tmp_path, site):  # noqa: F811
    ctx = _cve_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})
    for page, sid, words in ((render_main(ctx), "cves", "left alone (named on page 2),"),
                             (render_annex(ctx), "annex-cve", "left alone (named on page 2 of report.pdf),")):   # r1b SHOULD-4 (a)
        s = _sec(page, sid)
        assert words in s and "named in the summary" not in s, sid
    assert PARTLY in _sec(render_main(ctx), "glance")                                # page 2 does name it
