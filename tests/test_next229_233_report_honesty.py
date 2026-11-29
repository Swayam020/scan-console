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

from scanengine.report import render_html
import test_report_context as trc
from test_report_render import section, site  # noqa: F401  (pytest fixture)


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


# the camera with a second address the site's scope.fragile (192.0.2.7/32) does not name
CAM2 = {**trc.CAMERA, "ips": ["192.0.2.7", "192.0.2.8"]}
PARTLY = "on CAM01, 192.0.2.7 is fragile and was left alone (port-listed only); the fragile rule did not hold back its other address 192.0.2.8"


def test_229_a_device_with_one_fragile_address_names_it_and_is_not_called_never_probed(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site, over={"inventory.json": [trc.AGENTED, CAM2, trc.WORKSTATION]})
    k = ctx["kpis"]
    assert (k["fragile"], k["partly_fragile"], k["probed"]) == (0, 1, 3)
    assert k["scope_note"] == PARTLY
    out = _text(render_html(ctx))
    assert "fragile, not probed" not in out and "never probed for versions" not in out.split("7 Methodology")[0]
    s1 = _text(section(render_html(ctx), "Executive summary"))
    assert f"These counts leave out what was not probed. {PARTLY}" in s1
    assert f"{PARTLY}. Findings at a fragile address come only from what discovery, port listing and the SIEM's agent list saw." in s1
    import test_report_tiers_html as tth
    from scanengine.report_vulns import vulns_context
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    s2b = _text(tth.vulns_section(render_html(ctx)))
    assert "On 1 more device a fragile address was left alone (named in the summary), so these counts may leave out CVEs at that address." in s2b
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


def _no_products(devs):
    return [{**d, "ports": [{**p, "product": ""} for p in d["ports"]]} for d in devs]


def test_230_appendix_b_says_versions_were_not_checked_when_the_step_never_ran(tmp_path, site):  # noqa: F811
    quick = {k: v for k, v in trc.STAGES.items() if k in ("discover", "ports", "analyse")}
    page = render_html(trc.build_ctx(tmp_path, site, stages=quick, over={"inventory.json": _no_products(trc.DEVICES)}))
    b = _text(section(page, "Appendix B — Service versions"))
    assert "Nothing was found" not in b
    assert "Service versions were not checked in this run: this run's profile has no version step (see the methodology)." in b
    from scanengine.run import StageState
    failed = {**trc.STAGES, "versions": StageState(state="failed")}
    b = _text(section(render_html(trc.build_ctx(tmp_path / "f", site, stages=failed, over={"inventory.json": _no_products(trc.DEVICES)})),
                      "Appendix B — Service versions"))
    assert "Service versions were not checked in this run: the version step did not run to the end (see the methodology)." in b
    # a done versions step that saw no product keeps its own line
    b = _text(section(render_html(trc.build_ctx(tmp_path / "d", site, over={"inventory.json": _no_products(trc.DEVICES)})),
                      "Appendix B — Service versions"))
    assert "Nothing was found: no open port answered with a product name, so no version is evidence." in b


def test_233_the_scope_line_never_reads_fragile_nothing(tmp_path, site):  # noqa: F811
    (site.dir / "scope.fragile").write_text("# Fragile devices: discovery and port listing only.\n", encoding="utf-8")
    page = render_html(trc.build_ctx(tmp_path, site))
    m = _text(section(page, "7 Methodology and scope"))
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
