"""NEXT 229, 230, 233 (pen 30 Nov; report wording, from the B9 report-honesty reviews and ui-4's recheck). Synthetic fixture only.
229 (review 141aa470 M2 residual): inventory marks a device fragile when *any* of its addresses is, but the stages skip per
    address. A device with one fragile and one normal address is no longer counted "never probed": the report names the
    address that was left alone and says the fragile rule did not hold back its other address.
230 (review 141aa470, residual): Appendix B on a run whose versions step never ran (a quick profile) or did not finish says
    versions were not checked, never "Nothing was found".
233 (ui-4 recheck NIT 3): section 7's scope line, beside "N host(s) the scanner judged fragile", no longer reads
    "fragile nothing" when the site's own fragile file is empty: it says the site lists none and points at the scanner's own."""
import re
from html import unescape

from scanengine.report import render_annex, render_main
from scanengine.report_main import FRAGILE_MEANS
import test_report_context as trc
from test_report_render import site  # noqa: F401  (pytest fixture)
from test_report_context import checked_vulns  # noqa: E402


def _v2(ctx) -> str:
    """NEXT 168 R1 (v1 retired): the client report is v2's main report and its annex, rendered from the same context."""
    return render_main(ctx) + render_annex(ctx)


def section(page: str, sid: str) -> str:
    """One v2 page by its section id (glance, cves, method, annex-b …), up to the next section."""
    m = re.search(rf'<section[^>]*id="{sid}".*?(?=<section|</body>)', page, re.S)
    assert m, sid
    return m.group(0)


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


# the camera with a second address the site's scope.fragile (192.0.2.7/32) does not name
CAM2 = {**trc.CAMERA, "ips": ["192.0.2.7", "192.0.2.8"]}
PARTLY = "On CAM01, 192.0.2.7 is fragile and was left alone (port-listed only); the fragile rule did not hold back its other address 192.0.2.8"


def test_229_a_device_with_one_fragile_address_names_it_and_is_not_called_never_probed(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})
    k = ctx["kpis"]
    assert (k["fragile"], k["partly_fragile"], k["probed"]) == (0, 1, 3)
    assert k["scope_note"] == PARTLY
    main = render_main(ctx)
    # the glance figure and p6 keep their fixed legend (FRAGILE_MEANS) whatever the value (pen 30 Nov); here the value is 0,
    # so the legend claims nothing about CAM01 and is taken off before searching for the never-probed claim
    fig = re.findall(r'data-figure="fragile">.*?<div class="v[^"]*">\s*([^<]*?)\s*</div>', main, re.S)
    assert fig == ["0"], fig
    out = _text(main[:main.index('id="method"')])
    assert "Left alone on purpose 0 fragile devices, never probed" in out                     # p6's list is empty too (P1's p6 half)
    out = out.replace(FRAGILE_MEANS, "")                                 # the legend (glance + p6), same at any value
    assert "fragile, not probed" not in out and "never probed for versions" not in out
    assert f"These counts leave out what was not probed. {PARTLY}" in ctx["summary_points"]   # p2 shows 3 points (B3)
    s1 = _text(section(main, "glance"))
    assert f"{PARTLY}. Findings at a fragile address come only from what discovery, port listing and the SIEM's agent list saw." in s1
    import test_report_tiers_html as tth
    from scanengine.report_vulns import vulns_context
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    s2b = _text(section(render_main(ctx), "cves"))
    assert "On 1 device a fragile address was left alone (named on page 2), so these counts may leave out CVEs at that address." in s2b
    # review 09d61ba3 MUST-1: section 7 and the analyst's gaps say the same as section 1
    m = _text(section(render_main(ctx), "method"))
    assert "0 host(s) on the site's fragile list were discovered" in m
    assert ("On CAM01 only its fragile address 192.0.2.7 was left alone (port-listed only); the fragile rule "
            "did not hold back its other address.") in m
    from scanengine.analyst import _gaps
    gaps = _gaps(ctx, [trc.AGENTED, CAM2, trc.WORKSTATION])
    assert not any("never probed" in g for g in gaps)
    assert any(g == "on CAM01 only the fragile address 192.0.2.7 was left alone (port-listed only); its other address 192.0.2.8 was not held back" for g in gaps)
    # review 09d61ba3 SHOULD-3: an empty "nothing" line says a fragile address was left alone
    from scanengine.run import StageState
    smb0 = {**trc.STAGES, "smb": StageState(state="done", counts={"hosts": 0, "fingerprinted": 0})}
    page0 = _text(_v2(trc.build_ctx(tmp_path / "s", site, stages=smb0, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})))
    assert "No host to check: no host reached the SMB step; a fragile address on 1 device was left alone." in page0
    assert "fragile device was left alone" not in s2b


def test_229_a_device_whose_every_address_is_fragile_keeps_the_old_words(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site)                         # the standard camera: one address, site-listed
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["partly_fragile"]) == (1, 0)
    assert ctx["kpis"]["scope_note"] == ("1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, "
                                         "SMB, web, TLS or SSH")
    # both kinds at once: the two clauses, joined
    two = {**trc.WORKSTATION, "ips": ["192.0.2.9", "192.0.2.7"], "fragile": True}
    ctx = trc.build_ctx(tmp_path / "b", site, over={"inventory.json": [trc.AGENTED, trc.CAMERA, two]})
    assert ctx["kpis"]["scope_note"] == ("1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, "
                                         "SMB, web, TLS or SSH; on ADMIN, 192.0.2.7 is fragile and was left alone (port-listed "
                                         "only); the fragile rule did not hold back its other address 192.0.2.9")


def test_229_plurals_several_fragile_addresses_and_several_others(tmp_path, site):  # noqa: F811
    # review 09d61ba3 NIT-1: the site list names 192.0.2.7 only, so add auto-fragile addresses by run.json
    many = {**trc.CAMERA, "ips": ["192.0.2.7", "192.0.2.8", "192.0.2.11"]}
    ctx = trc.build_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, many, trc.WORKSTATION]})
    assert ctx["kpis"]["scope_note"] == ("On CAM01, 192.0.2.7 is fragile and was left alone (port-listed only); the fragile "
                                         "rule did not hold back its other addresses 192.0.2.8, 192.0.2.11")
    import test_report_auto_fragile as raf
    two = {**trc.CAMERA, "ips": ["192.0.2.7", "192.0.2.9", "192.0.2.12"], "fragile": True}
    ctx, page = raf.build(tmp_path / "m", auto=raf.AUTO, devices=[trc.AGENTED, two, {**trc.WORKSTATION, "ips": ["192.0.2.13"]}])
    assert ctx["kpis"]["scope_note"] == ("On CAM01, 192.0.2.7, 192.0.2.9 are fragile and were left alone (port-listed only); "
                                         "the fragile rule did not hold back its other address 192.0.2.12")
    assert ("On CAM01 only its fragile addresses 192.0.2.7, 192.0.2.9 were left alone (port-listed only); the fragile rule "
            "did not hold back its other address.") in raf.method_text(page)
    assert "0 host(s) on the site's fragile list and 0 host(s) the scanner judged fragile" in raf.method_text(page)

    # the plural aside, with two site-listed addresses on one device and an SMB step that reached no host
    from scanengine.run import StageState
    from scanengine.site import load_site
    root = tmp_path / "p"
    d = trc.make_site(root)
    (d / "scope.fragile").write_text("192.0.2.7/32\n192.0.2.6/32\n", encoding="utf-8")
    smb0 = {**trc.STAGES, "smb": StageState(state="done", counts={"hosts": 0, "fingerprinted": 0})}
    three = {**trc.AGENTED, "ips": ["192.0.2.5", "192.0.2.6", "192.0.2.7"], "fragile": True}
    ctx = trc.build_ctx(root / "r", load_site(trc.SITE, root=root), stages=smb0,
                        over={"inventory.json": [three, {**trc.CAMERA, "fragile": False, "ips": ["192.0.2.3"]}, trc.WORKSTATION]})
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["partly_fragile"], ctx["kpis"]["partly_left"]) == (0, 1, 2)
    out = _text(_v2(ctx))
    assert "No host to check: no host reached the SMB step; fragile addresses on 1 device were left alone." in out


def _no_products(devs):
    return [{**d, "ports": [{**p, "product": ""} for p in d["ports"]]} for d in devs]


def test_230_appendix_b_says_versions_were_not_checked_when_the_step_never_ran(tmp_path, site):  # noqa: F811
    quick = {k: v for k, v in trc.STAGES.items() if k in ("discover", "ports", "analyse")}
    page = _v2(trc.build_ctx(tmp_path, site, stages=quick, over={"inventory.json": _no_products(trc.DEVICES)}))
    b = _text(section(page, "annex-b"))
    assert "Nothing was found" not in b
    assert "Service versions were not checked in this run: this run's profile has no version step (see the methodology)." in b
    from scanengine.run import StageState
    failed = {**trc.STAGES, "versions": StageState(state="failed")}
    b = _text(section(_v2(trc.build_ctx(tmp_path / "f", site, stages=failed, over={"inventory.json": _no_products(trc.DEVICES)})),
                      "annex-b"))
    assert "Service versions were not checked in this run: the version step failed." in b      # review 94d5bc96 SHOULD-5
    # review 09d61ba3 SHOULD-4: skipped and partial are worded by what they mean
    for state, reason, want in [
            ("skipped", "needs ports", "Service versions were not checked in this run: the version step was skipped: needs ports."),
            ("skipped", None, "Service versions were not checked in this run: the version step was skipped (see the methodology)."),
            # review 801beb77 NIT-B: the hosts never asked (fragile) are said apart from the ones the step failed on
            ("partial", None, "Service versions were checked on only some hosts: the step failed on some of the hosts it asked "
                              "(see the methodology); 1 fragile device was left alone. On those checked, no open port answered "
                              "with a product name."),
            ("failed", "nmap -sV gave no result: nmap exited 0 but its output could not be read",
             "Service versions were not checked in this run: the version step failed: nmap -sV gave no result: nmap exited 0 "
             "but its output could not be read."),
            ("stopped", None, "Service versions were not checked in this run: the version step did not finish (see the methodology).")]:
        st = {**trc.STAGES, "versions": StageState(state=state, reason=reason)}
        b = _text(section(_v2(trc.build_ctx(tmp_path / f"{state}{reason}", site, stages=st,
                                                    over={"inventory.json": _no_products(trc.DEVICES)})),
                          "annex-b"))
        assert want in b, (state, b)
    # a done versions step that saw no product keeps its own line
    b = _text(section(_v2(trc.build_ctx(tmp_path / "d", site, over={"inventory.json": _no_products(trc.DEVICES)})),
                      "annex-b"))
    assert "Nothing was found: no open port answered with a product name, so no version is evidence." in b


def test_233_the_scope_line_never_reads_fragile_nothing(tmp_path, site):  # noqa: F811
    (site.dir / "scope.fragile").write_text("# Fragile devices: discovery and port listing only.\n", encoding="utf-8")
    page = _v2(trc.build_ctx(tmp_path, site))
    m = _text(section(page, "method"))
    assert "fragile nothing" not in m
    assert "fragile: none listed by the site" in m


def test_233_beside_the_scanners_own_count_the_empty_site_list_points_at_it(tmp_path, monkeypatch):
    import test_report_auto_fragile as raf
    monkeypatch.setitem(trc.SCOPE_FILES, "scope.fragile", "# Fragile devices: none on this site.\n")   # the site lists none
    _, page = raf.build(tmp_path, auto=raf.AUTO, devices=[trc.AGENTED, {**trc.CAMERA, "fragile": False}, raf.flagged(trc.WORKSTATION)])
    m = raf.method_text(page)
    assert "0 host(s) on the site's fragile list and 1 host(s) the scanner judged fragile" in m
    assert "fragile nothing" not in m
    assert "fragile: none listed by the site (the 1 host(s) the scanner judged fragile itself are counted above)." in m


def test_229_an_auto_fragile_address_on_a_two_address_device_is_the_one_named(tmp_path):
    import test_report_auto_fragile as raf
    two = {**trc.WORKSTATION, "ips": ["192.0.2.9", "192.0.2.10"], "fragile": True}
    ctx, page = raf.build(tmp_path, auto=raf.AUTO, devices=[trc.AGENTED, trc.CAMERA, two])
    assert ctx["kpis"]["scope_note"] == ("1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, "
                                         "SMB, web, TLS or SSH; on ADMIN, 192.0.2.9 is fragile and was left alone (port-listed "
                                         "only); the fragile rule did not hold back its other address 192.0.2.10")


def test_233_nit_a_the_pointer_also_names_a_partly_device_the_scanner_judged(tmp_path, monkeypatch):
    # review 801beb77 NIT-A: ADMIN's 192.0.2.9 is auto-fragile, its 192.0.2.10 is not; the site lists none
    import test_report_auto_fragile as raf
    monkeypatch.setitem(trc.SCOPE_FILES, "scope.fragile", "# Fragile devices: none on this site.\n")
    two = {**trc.WORKSTATION, "ips": ["192.0.2.9", "192.0.2.10"], "fragile": True}
    _, page = raf.build(tmp_path, auto=raf.AUTO, devices=[trc.AGENTED, {**trc.CAMERA, "fragile": False}, two])
    m = raf.method_text(page)
    # review 94d5bc96 NIT: no "the 0 host(s)" beside a device the scanner did judge
    assert "fragile: none listed by the site (a device with only some fragile addresses is named above)." in m
    assert "On ADMIN only its fragile address 192.0.2.9 was left alone" in m
