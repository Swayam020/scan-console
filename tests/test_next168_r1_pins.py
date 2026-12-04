"""NEXT 168 R1 (PLAN §R1 B, ui-3 30 Nov): v1 fact tests C4b deleted outright, each pinned again on v2's main report or annex.
B1 (footer escaping) is in test_report_render (with A3); B9 (logo and fonts inline, nothing fetched) is held by test_theme's
test_a_themed_report_takes_the_themes_accent_and_logo_and_nothing_fetched and ..._when_the_switch_is_on. The rest are here,
each named after the v1 test it replaces. Synthetic only (RFC 5737)."""
import re
from html import unescape

import test_report_context as trc
from scanengine.client_words import client_text
from scanengine.report import render_annex, render_main
from scanengine.site import load_site
from test_report_render import site  # noqa: F401  (pytest fixture)


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def _raw(page: str, sid: str) -> str:
    m = re.search(rf'<section[^>]*id="{sid}".*?(?=<section|</body>)', page, re.S)
    assert m, sid
    return m.group(0)


def _sec(page: str, sid: str) -> str:
    return _text(_raw(page, sid))


def _no_siem_ctx(tmp_path):
    root = tmp_path / "nosiem"
    trc.make_site(root, name="none-site", siem=trc.NO_SIEM)
    return trc.build_ctx(tmp_path / "r", load_site("none-site", root=root))


# B2: a_site_with_no_siem_prints_three_kpis_and_names_no_siem
def test_b2_a_site_with_no_siem_names_no_siem_on_p2_and_p7(tmp_path):
    main = render_main(_no_siem_ctx(tmp_path))
    p2, p7 = _sec(main, "glance"), _sec(main, "changes")
    assert "run an active SIEM agent" not in p2 and "SIEM's agent list" not in p2
    assert "No SIEM is configured for this site." in p7
    assert "SIEM alerts about this scan" not in p7 and "SIEM agent register" not in p7


# B3: a_run_that_never_asked_the_siem_shows_a_dash_for_alerts + a_kpi_with_no_alert/agent_figure_says_so
def test_b3_an_unasked_siem_figure_reads_in_words_never_0(tmp_path, site):  # noqa: F811
    p7 = _sec(render_main(trc.build_ctx(tmp_path / "a", site, over={"wazuh.json": None})), "changes")
    assert "SIEM alerts were not checked in this run, so this report says nothing about whether the SIEM saw the scan." in p7
    assert "SIEM alerts about this scan" not in p7
    unchecked = trc.build_ctx(tmp_path / "b", site, over={
        "inventory.json": [dict(d, wazuh=None, wazuh_checked=False) for d in trc.DEVICES], "wazuh.json": None})
    main = render_main(unchecked)
    p7 = _sec(main, "changes")
    assert ("SIEM agent coverage was not checked in this run, so it can claim neither a monitored host nor an unmonitored "
            "one.") in p7
    assert "of 3 devices have an active agent" not in p7
    assert "run an active SIEM agent" not in _sec(main, "glance")          # no 0 agents on p2 either


# B4: a_site_that_names_a_siem_prints_the_two_siem_tiles_and_the_clause
def test_b4_a_site_with_a_siem_prints_its_clause_and_both_siem_blocks(tmp_path, site):  # noqa: F811
    main = render_main(trc.build_ctx(tmp_path, site))
    assert "4 addresses answered, on 3 devices; 2 of them run an active SIEM agent." in _sec(main, "glance")
    p7 = _sec(main, "changes")
    assert "The run looked every device up in the SIEM agent register: 1 of 3 devices have an active agent" in p7
    assert "SIEM alerts about this scan" in p7 and "No SIEM is configured" not in p7


# B5: the_devices_tile_carries_the_unknown_count_in_its_caption (+ a_run_that_gave_every_device_a_role, at nought)
def test_b5_the_devices_figure_carries_the_unknown_count(tmp_path, site):  # noqa: F811
    hosts = [trc.device("192.0.2.5", netbios="HOST01", role="workstation", ports=[trc.port(22, service="ssh")]),
             trc.device("192.0.2.7", netbios="BOX02", role="unknown", ports=[trc.port(8888)])]
    p2 = _sec(render_main(trc.build_ctx(tmp_path / "a", site, over={
        "inventory.json": hosts, "diff.json": None, "findings.json": {"findings": [], "rule_errors": []}})), "glance")
    # NEXT 496: the count, then one per reason in the fixed order
    assert "Devices found Every device that answered inside the range this scan was given; 1 of them could not be given " \
           "a type yet: 1 services seen, no matching rule. 2" in p2
    assert "0 of them could not be given a type yet." in _sec(render_main(trc.build_ctx(tmp_path / "b", site)), "glance")


# B6: the_summary_lists_the_sentences_the_context_produced (p2 prints the first 3, by design: PLAN §R1 item 6, B3 ruling)
def test_b6_p2_prints_the_first_three_summary_points_in_client_words(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site)
    assert len(ctx["summary_points"]) > 3
    p2 = _sec(render_main(ctx), "glance")
    block = p2[p2.index("Three points for the management meeting"):]
    for point in ctx["summary_points"][:3]:
        assert client_text(point) in block, point
    assert ctx["summary_points"][3] not in block


# B7: every_finding_is_a_card_with_its_rule_its_devices_and_its_action, finding_cards_are_ordered_worst_first_and_carry_their
# _severity, the_action_table_is_one_row_per_finding_in_the_order_worst_first
def test_b7_p4_one_row_per_finding_worst_first_with_rule_devices_and_action(tmp_path, site):  # noqa: F811
    raw = _raw(render_main(trc.build_ctx(tmp_path, site)), "findings")
    rows = re.findall(r'<tr class="finding f-(\w+)">(.*?)</tr>', raw, re.S)
    assert [sev for sev, _ in rows] == ["critical", "high", "info"]
    want = (("SMB signing not required", "smb-unsigned", (("FILE01", "192.0.2.5"),), "Require SMB signing on every file server."),
            ("No SIEM agent", "no-agent", (("CAM01", "192.0.2.7"), ("ADMIN", "192.0.2.9")),
             "Enrol the host with the SIEM manager."),
            ("Web panel exposed", "web-panel", (("CAM01", "192.0.2.7"),), "Confirm the panel should face the LAN."))
    for (sev, row), (title, rule, devices, action) in zip(rows, want):
        text = _text(row)
        assert title in text and rule in text and f"Action: {action}" in text, text
        assert sev.capitalize() in text
        for name, ip in devices:
            assert name in text and ip in text, (title, name)


# B8: each_appendix_starts_a_fresh_page (+ an_appendix_with_rows_breaks_the_page_and_one_without_does_not)
def test_b8_an_annex_section_with_rows_starts_a_fresh_page_and_an_empty_one_does_not(tmp_path, site):  # noqa: F811
    import test_report_tiers_html as tth
    from scanengine.report_vulns import vulns_context
    ctx = trc.build_ctx(tmp_path / "a", site)
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    annex = render_annex(ctx)
    for sid in ("annex-a", "annex-b", "annex-c", "annex-cve", "annex-h"):      # G (no fix released) and I (ruled out) print only with rows of their own
        assert re.search(rf'<section (?:id="{sid}" class="page"|class="page" id="{sid}")', annex), sid
    empty = render_annex(trc.build_ctx(tmp_path / "b", site, over={
        "inventory.json": [], "diff.json": None, "wazuh.json": None, "findings.json": {"findings": [], "rule_errors": []}}))
    assert re.search(r'<section id="annex-b">', empty)                     # two lines of "nothing" get no page to themselves
