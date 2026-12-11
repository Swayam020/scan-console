"""NEXT 507 (4 Dec office-scan check D4+D7, made-up RFC 5737 data only): the main report's section 7
must not speak engine internals. D4: no "Pass B", "template map/tag" or "nuclei" in "What the scan could
not check"; the stage table says each count in client words, with the raw key=value counters only in
the loopback technical annex (Appendix J). D7: "New devices" is capped at 8 with an "and N more" pointer
to the annex, and when the previous run saw far fewer hosts the page says so instead of reading every
address as a new arrival. Every pointer resolves to text that is actually rendered."""
import re
from html import unescape

import pytest

import test_report_context as t
from scanengine.report import build_context, count_word, render_annex, render_main
from scanengine.run import StageState
from scanengine.site import load_site

NEW_CAP = 8


def text(fragment: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def section(page: str, sid: str) -> str:
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


def gaps_section(page: str) -> str:
    return page.split("<h3>What the scan could not check</h3>", 1)[1].split("<h", 1)[0]


def render(tmp_path, *, diff=None, previous_devices=None, current_devices=None, **stages):
    t.make_site(tmp_path)
    stages = {"discover": StageState("done"), **stages, "analyse": StageState("done")}
    artefacts = t.run_files({"diff.json": diff}) if diff is not None else None
    if current_devices is not None:
        artefacts = {**(artefacts or t.run_files({})),
                     "inventory.json": [{"id": f"198.51.100.{i}", "ips": [f"198.51.100.{i}"],
                                         "macs": [], "names": {}, "ports": [], "web": [],
                                         "wazuh": None, "wazuh_checked": False, "fragile": False,
                                         "role": "unknown", "evidence": []}
                                        for i in range(1, current_devices + 1)]}
    run_dir = t.plant(tmp_path, stages=stages, artefacts=artefacts)
    if diff is not None and previous_devices is not None:
        prev = run_dir.parent / diff["previous"]
        prev.mkdir(parents=True)
        (prev / "inventory.json").write_text(
            "[" + ",".join('{"id": "192.0.2.%d"}' % i for i in range(previous_devices)) + "]")
    return render_main(build_context(run_dir, load_site(t.SITE, root=tmp_path), t.NOW))


def test_unmapped_web_technologies_are_in_client_words_not_engine_words(tmp_path):
    from scanengine.nuclei_pass_b import PASS_B_TAG_MAX
    web = StageState("done", counts={
        "pass_b_unmapped_tech": {"Zope": 2, "Acme CMS": 5},
        "pass_b_unmapped_templates": {"odd": 1, "wordpress": PASS_B_TAG_MAX + 900, "none": 0},
        "pass_b_as_fallback": {"wordpress": 3}})
    body = text(gaps_section(render(tmp_path, web=web)))
    assert "Pass B" not in body and "template map" not in body and "template tag" not in body
    assert "nuclei" not in body and "tag selection" not in body
    assert "Zope: 2" in body and "Acme CMS: 5" in body
    assert f"wordpress: {PASS_B_TAG_MAX + 900} (too broad for a check: automatic scan ran)" in body
    assert "odd: 1" in body and "none: 0 (nothing to run)" in body
    assert "automatic scan" in body                      # the plain name for the fallback


def test_the_web_check_carry_sentence_does_not_name_nuclei(tmp_path):
    web = StageState("done", counts={"carried": 2, "scanned": 1, "carried_from": "20261110_100000",
                                     "carried_findings": 0})
    body = text(section(render(tmp_path, web=web), "method"))
    assert "carried over" in body and "nuclei" not in body


def test_the_stage_table_prints_client_words_and_no_raw_keys_or_hashes(tmp_path):
    web = StageState("done", counts={
        "urls": 7, "confirmed": 6, "findings": 12, "checks": 9, "unparsed": 1,
        "pass_a_rule": "A-recommended/v9", "pass_a_map_sha256": "a" * 64,
        "pass_b_unmapped_tech": {"Zope": 2}, "pass_b_unmapped_templates": {"zope": 2},
        "pass_b_services_without_tags": 1, "pass_b_total_requests": 230,
        "pass_a_total_requests": 200, "pass_a_requests_per_service": 28.6,
        "pass_a_templates_selected": 12, "templates_sha256": "b" * 64,
        "templates_version": "v10.5.2", "template_filter": "f" * 64,
        "scanner": "nmap", "naabu_mode": "syn", "timed_out": ["192.0.2.5"],
        "errors": {"ERR_FCREATE": 3, "mass-mode: timeout": 5}})
    page = render(tmp_path, web=web)
    method = section(page, "method")
    body = text(method)
    # NEXT 581 (defect 9, pen Q4): a busy stage prints six short client-word lines, then a pointer,
    # not the ~18-count comma wall QA saw. These are the web stage's first six, in run.json order.
    row = re.search(r"<tr><td>web</td>.*?</tr>", method, re.S).group(0)
    cell = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)[2]
    lines = [text(p) for p in re.split(r"<br\s*/?>", cell) if text(p)]
    assert lines == ["7 web pages found", "6 web pages answered", "9 web checks",
                     "1 line not parsed", "first web check rule: recorded (Appendix J)",
                     "first web check list fingerprint: recorded (Appendix J)",
                     "and 13 more in Appendix J of the technical annex"], lines
    for raw in ("pass_a_rule", "pass_a_map_sha256", "pass_b_unmapped_tech", "pass_b_unmapped_templates",
                "pass_b_services_without_tags", "pass_b_total_requests", "pass_a_total_requests",
                "pass_a_requests_per_service", "pass_a_templates_selected", "templates_sha256",
                "template_filter", "templates_version", "naabu_mode", "a" * 64, "b" * 64,
                "f" * 64, "urls=7", "confirmed=6", "checks=9", "findings=12", "unparsed=1",
                "pass_b_unmapped_tech=1"):
        assert raw not in body, raw
    # the pointer the cap claims must be true on the page
    assert "Appendix J" in body and "What each step recorded" in body


def test_the_annex_keeps_the_raw_counters(tmp_path):
    web = StageState("done", counts={"pass_a_map_sha256": "a" * 64,
                                     "pass_b_unmapped_tech": {"Zope": 2}})
    t.make_site(tmp_path)
    stages = {"discover": StageState("done"), "web": web, "analyse": StageState("done")}
    ctx = build_context(t.plant(tmp_path, stages=stages), load_site(t.SITE, root=tmp_path), t.NOW)
    annex = render_annex(ctx)
    j = annex[annex.index('<section id="annex-j"'):]
    assert "pass_a_map_sha256=" + "a" * 64 in j
    assert "pass_b_unmapped_tech=" in j and "Zope" in j


def test_an_unlabelled_counter_is_not_given_invented_client_words():
    # NEXT 507: only counts a client can read get a label; an engine-internal key stays in Appendix J
    assert count_word("brand_new_key", "SENTINEL") == "recorded (Appendix J)"


def test_new_devices_are_capped_with_a_pointer_to_the_annex(tmp_path):
    new = [f"198.51.100.{i}" for i in range(1, 13)]
    diff = {"previous": "20261110_100000", "new": new, "gone": [], "changes": [], "agents": None}
    body = text(section(render(tmp_path, diff=diff), "changes"))
    assert "New devices: " + ", ".join(new[:NEW_CAP]) + f" and {len(new) - NEW_CAP} more" in body
    assert new[NEW_CAP] not in body and new[-1] not in body
    assert "The new devices are listed in full in Appendix A of the technical annex." in body


def test_exactly_the_cap_has_no_more_line(tmp_path):
    new = [f"192.0.2.{i}" for i in range(1, NEW_CAP + 1)]
    diff = {"previous": "20261110_100000", "new": new, "gone": [], "changes": [], "agents": None}
    body = text(section(render(tmp_path, diff=diff), "changes"))
    assert "and 0 more" not in body and "and" not in body.split("Devices no longer seen")[0].split("New devices:")[1]


def test_most_devices_new_because_the_previous_run_saw_fewer_hosts(tmp_path):
    new = [f"198.51.100.{i}" for i in range(1, 39)]
    diff = {"previous": "20261110_100000", "new": new, "gone": [], "changes": [], "agents": None}
    body = text(section(render(tmp_path, diff=diff, previous_devices=1, current_devices=62), "changes"))
    assert ("Most of the devices in this run are listed as new because the earlier run saw far fewer "
            "devices, not because this many arrived.") in body


def test_no_new_arrivals_note_when_the_previous_run_saw_a_similar_number(tmp_path):
    new = [f"192.0.2.{i}" for i in range(1, 10)]
    diff = {"previous": "20261110_100000", "new": new, "gone": [], "changes": [], "agents": None}
    body = text(section(render(tmp_path, diff=diff, previous_devices=40, current_devices=62), "changes"))
    assert "far fewer" not in body


def test_no_new_devices_line_is_still_plain(tmp_path):
    diff = {"previous": "20261110_100000", "new": [], "gone": [], "changes": [], "agents": None}
    body = text(section(render(tmp_path, diff=diff), "changes"))
    assert "New devices: none" in body and "more" not in body.split("Devices no longer seen")[0]


def test_annex_lists_every_new_device_and_the_previous_run(tmp_path):
    new = [f"198.51.100.{i}" for i in range(1, 13)]
    diff = {"previous": "20261110_100000", "new": new, "gone": ["198.51.100.99"], "changes": [], "agents": None}
    t.make_site(tmp_path)
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"diff.json": diff})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    a = text(render_annex(ctx))
    assert "Changes since the previous run" in a
    for ip in new + ["198.51.100.99", "20261110_100000"]:
        assert ip in a, ip


def test_odd_diff_shapes_are_safe_and_stay_plain(tmp_path):
    from scanengine.report import _changes
    assert _changes(None) is None
    assert _changes({}) is None
    assert _changes({"previous": "20261110_100000", "new": None, "gone": "junk", "changes": "junk"})["new"] == []
    assert _changes({"previous": "20261110_100000", "new": [None, 7, "192.0.2.1"],
                     "gone": [None, "192.0.2.2"], "changes": [None, "junk"]})["gone"] == ["192.0.2.2"]
    assert _changes({"previous": "20261110_100000", "new": "192.0.2.1"})["new"] == []
    assert _changes({"previous": "../outside", "new": []}, tmp_path)["previous_devices"] is None
    assert _changes({"previous": "20261110_100000", "new": []}, tmp_path)["previous_devices"] is None


def test_stage_specific_labels_and_fixed_value_words():
    from scanengine.report import count_cell
    assert count_cell("findings", 4, "web") == "4 web check matches"
    assert count_cell("findings", 1, "analyse") == "1 finding from the scan's rules"
    assert count_cell("hosts", 2, "smb") == "2 devices with Windows file sharing"
    assert count_cell("scanner", "nmap", "ports") == "port scanner: the scan"
    assert count_cell("scanner", "naabu+nmap", "ports") == "port scanner: the port scan + the scan"
    assert count_cell("naabu_mode", "syn", "ports") == "port scan mode: SYN"
    assert count_cell("failed", 2, "versions") == "2 devices whose version check failed"
    assert count_cell("failed", 2, "ssh") == "2 SSH checks that failed"
    assert count_cell("skipped", 2, "tls") == "2 encryption checks skipped"
    assert count_cell("services", 2, "vulns") == "2 services matched to known vulnerabilities"
    assert count_cell("pass_b_rule", "B-tech/v3", "web") == "second web check rule: recorded (Appendix J)"
    assert count_cell("carry_note", "run 20261110_100000 used another Pass A tag map", "web") == (
        "earlier web results not reused: run 20261110_100000 used another first web check list")
    assert count_cell("carry_note", "run 20261110_100000 has unreadable nuclei lines", "web") == (
        "earlier web results not reused: run 20261110_100000 has unreadable web check lines")


def test_every_count_the_engine_writes_has_a_client_label_or_is_deliberately_hidden():
    """A new stage count must get true client words (or an explicit reason to stay in Appendix J), not a raw key
    on the LAN-served main report. This is the reader map the checklist asks for, in code."""
    from scanengine.report import COUNT_LABELS, COUNT_LABELS_BY_STAGE, NEW_DEVICES_SHOWN
    from scanengine.run import COUNTS_NOT_SHOWN, GROUPED_COUNTS
    assert NEW_DEVICES_SHOWN == 8
    hidden = set(COUNTS_NOT_SHOWN) | set(GROUPED_COUNTS) | {"estimate_s", "actual_s"}
    keys = set(COUNT_LABELS) | {k for _, k in COUNT_LABELS_BY_STAGE} | hidden
    # writer keys found by grep of scanengine at this base; each is labelled or deliberately hidden
    for key in ("targets live tcp arp_only via_names arp_scan ping hosts with_open open_ports scanner naabu_mode capped "
                "unparsed extra_ports extra_retry extra_unparsed extra_ports_fragile extra_fragile_retry "
                "extra_fragile_unparsed failed_groups signature_ports auto_fragile_count auto_fragile_s "
                "nodeport_ports nodeport_hosts nodeport_retry nodeport_unparsed nodeport_stray "
                "auto_fragile_fallback_count probed fragile_skipped unconfirmed_skipped failed failed_hosts cleanup_failed "
                "derive_failed versions_not_exact fingerprinted urls confirmed httpx_rows_dropped name_targets "
                "name_services findings checks nuclei_lines_dropped carried scanned carry_note shared full_web pass_a_rule "
                "pass_a_map_sha256 pass_a_templates_selected templates_sha256 template_filter pass_b_rule pass_b_map_sha256 "
                "pass_b_templates_selected pass_b_total_requests pass_b_services_without_tags pass_b_fallback "
                "pass_b_dropped_tags pass_b_timed_out timed_out pass_b_unmapped_tech pass_b_unmapped_templates "
                "pass_b_as_fallback pass_a_total_requests pass_a_requests_per_service pass_a_missing "
                "pass_a_tree_selected listed_removed_pass_a listed_removed_pass_b listed_emptied_pass_a "
                "outside_fetch_prewarm_s give_up_budget gave_up gave_up_unknown_carried give_up_skipped_urls "
                "give_up_skipped_calls unattributed httpx_give_ups issues errors skip_reasons parallel_source mode "
                "parallel_fallback with_failures candidates tried works skipped refused table_errors agents_active "
                "agents_lines_dropped alerts_from_scan services services_from_headers services_without_product matches "
                "kev likely possible ruled_out vmsa_rows vmsa_likely devices addresses rule_errors cdn_errors hv_devices "
                "hv_cleared hv_confirmed hv_error hv_skipped hv_estimate_s hv_reads_s carried_from carried_findings "
                "carried_web_findings carried_other_findings templates_version gave_up_hosts actual_s estimate_s "
                "estimate_first_s estimate_revised "
                "cache_checked cache_not_answering "
                "probe_only probe_only_answered probe_only_failed probe_only_not_asked").split():      # NEXT 345 r1 (hunter #4)
        assert key in keys, key


def test_345_the_probe_only_counts_read_in_client_words():
    """NEXT 345 r1 (hunter #4): the web stage's probe of the other open ports says what it asked and found, and a
    probe that timed out says so on the main report; a tool's own exit text stays in Appendix J."""
    from scanengine.report import count_cell
    from scanengine.stages import timeout_reason
    from scanengine.stages.web import PROBE_TIMEOUT
    assert count_cell("probe_only", 3, "web") == "3 other open ports asked for a web page"
    assert count_cell("probe_only", 1, "web") == "1 other open port asked for a web page"
    assert count_cell("probe_only_answered", 2, "web") == "2 other open ports answering as a web page"
    assert count_cell("probe_only_not_asked", 7, "web") == "7 other open ports not asked for a web page"
    assert count_cell("probe_only_failed", timeout_reason(PROBE_TIMEOUT), "web") == (
        "web check of the other open ports not finished: timed out after 20 min")
    assert count_cell("probe_only_failed", "httpx exited 1", "web") == (
        "web check of the other open ports not finished: recorded (Appendix J)")


def test_no_arrivals_note_without_a_readable_previous_inventory(tmp_path):
    new = [f"198.51.100.{i}" for i in range(1, 39)]
    diff = {"previous": "20261110_100000", "new": new, "gone": [], "changes": [], "agents": None}
    body = text(section(render(tmp_path, diff=diff), "changes"))
    assert "and 30 more" in body
    assert "far fewer" not in body                        # no baseline count: no claim about why


def test_annex_carries_port_changes_too(tmp_path):
    diff = {"previous": "20261110_100000", "new": [], "gone": [],
            "changes": [{"device": "192.0.2.5", "opened": [8000], "closed": [80],
                         "versions": [{"port": 22, "before": "OpenSSH 8.2", "after": "OpenSSH 8.9"}]}],
            "agents": {"before": 1, "after": 2}}
    t.make_site(tmp_path)
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"diff.json": diff})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    a = text(render_annex(ctx))
    assert "192.0.2.5: 8000 newly seen open; 80 no longer seen open" in a
    assert "Agent coverage: 1 agented before, 2 now" in a
    assert "{'port': 22, 'before': 'OpenSSH 8.2', 'after': 'OpenSSH 8.9'}" in a


def test_unmapped_technology_names_go_through_client_words(tmp_path):
    web = StageState("done", counts={"pass_b_unmapped_tech": {"nuclei": 2, "Zope": 1}})
    body = text(gaps_section(render(tmp_path, web=web)))
    assert "Zope: 1" in body
    assert "the web check: 2" in body and "nuclei: 2" not in body


@pytest.mark.parametrize("key,value,cell", [
    ("nodeport_ports", 3, "3 Kubernetes NodePorts found open"),
    # r1 F7: a word value reads as the check's state, never as "a NodePort was found open"
    ("nodeport_ports", 0, "0 Kubernetes NodePorts found open"),
    ("nodeport_ports", "not checked: needs naabu", "Kubernetes NodePort check: not checked"),
    ("nodeport_ports", "not checked: quiet set unreadable", "Kubernetes NodePort check: not checked"),
    ("nodeport_ports", "not checked: rules unreadable", "Kubernetes NodePort check: not checked"),
    ("nodeport_ports", "not checked: every host went quiet", "Kubernetes NodePort check: not checked"),
    ("nodeport_ports", "failed: NodePorts not listed (quiet race: no_time)", "Kubernetes NodePort check: failed"),
    ("nodeport_ports", None, "Kubernetes NodePort check: not recorded"),
    ("nodeport_stray", 1, "1 Kubernetes NodePort check answer not asked for, left out"),
    ("nodeport_stray", 3, "3 Kubernetes NodePort check answers not asked for, left out"),
    ("nodeport_hosts", 2, "2 devices given the Kubernetes NodePort check"),
    ("nodeport_retry", "naabu exited 1", "Kubernetes NodePort check first failure: recorded (Appendix J)"),
    ("nodeport_unparsed", 1, "1 Kubernetes NodePort line not parsed")])
def test_the_nodeport_counts_read_in_client_words(key, value, cell):
    """347 (MF-11, r2 should): the five counts have client labels; a coverage gap prints "not checked"."""
    from scanengine.report import count_cell
    assert count_cell(key, value, "ports") == cell
