"""NEXT 54 (c), DQ2 (PEN-RECS-24N-2): the console host page says WHY a device is fragile. The
site's own scope.fragile wins (an address on both lists is the site's, as report.auto_rows reads
it); otherwise the scanner's signature and its why for the first of the device's addresses the
run's auto set holds; a fallback signature says what could not finish; a fragile device neither
list explains says the reason was not recorded. RFC 5737 addresses only."""
import json

from scanengine.report import fragile_reason
from tests.test_web_unclassified import RUN_ID, SITE, UNKNOWN_CAM, build, make_site, plant

FRAGILE_CAM = {**UNKNOWN_CAM, "fragile": True}       # 192.0.2.30 + 192.0.2.31, neither site-listed
SITE_HOST = {**UNKNOWN_CAM, "id": "192.0.2.50", "ips": ["192.0.2.50"], "fragile": True}
SITE_NETS_ADDR = "192.0.2.50"                         # scope.fragile in the shared fixture


def _row(tmp_path, device, auto=..., site_yaml=None) -> str:
    """The host page's Fragile row (its <dd>), as served."""
    runs_root, sites_root, client = build(tmp_path)
    d = make_site(sites_root)
    if site_yaml is not None:
        (d / "site.yml").write_text(site_yaml, encoding="utf-8")
    run_dir = plant(runs_root, RUN_ID, devices=[device])
    if auto is not ...:
        state = json.loads((run_dir / "run.json").read_text())
        state["auto_fragile"] = auto
        (run_dir / "run.json").write_text(json.dumps(state))
    resp = client.get(f"/runs/{SITE}/{RUN_ID}/hosts/{device['id']}")
    assert resp.status_code == 200
    html = resp.text
    start = html.index("<dt>Fragile</dt>")
    return html[start: html.index("</dd>", start)]


def test_a_site_listed_host_says_the_site_lists_it(tmp_path):
    row = _row(tmp_path, SITE_HOST, {})
    assert "listed fragile by this site" in row and "scope.fragile" not in row   # NEXT 533
    assert "probes were limited to discovery and port" in row


def test_an_address_on_both_lists_is_the_sites(tmp_path):
    row = _row(tmp_path, SITE_HOST, {SITE_NETS_ADDR: {"signature": "camera-ports",
                                                      "why": "TCP 554 open"}})
    assert "listed fragile by this site" in row and "scanner" not in row


def test_a_device_with_one_site_listed_address_is_the_sites(tmp_path):
    # matches the report: a device is the scanner's own find only when none of its addresses is the
    # site's (report._auto_method)
    dev = {**FRAGILE_CAM, "ips": ["192.0.2.31", SITE_NETS_ADDR]}
    row = _row(tmp_path, dev, {"192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}})
    assert "listed fragile by this site" in row and "scanner" not in row


def test_an_auto_host_names_the_signature_and_why(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.31": {"signature": "ot-ics-ports",
                                                      "why": "TCP 502 open"}})
    assert "judged fragile by the scanner: OT, ICS or building control (TCP 502 open)" in row


def test_a_fallback_says_what_could_not_finish(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.30": {"signature": "ports-fallback",
                                                      "why": "signature ports not listed"}})
    assert ("treated as fragile because the extra port listing the check needs did not finish"
            in row)


def test_a_fragile_device_neither_list_explains_says_not_recorded(tmp_path):
    for i, auto in enumerate((..., None, {}, ["192.0.2.30"], "x", 7)):
        row = _row(tmp_path / str(i), FRAGILE_CAM, auto)
        assert "the reason was not recorded" in row, auto


def test_a_site_that_will_not_load_still_names_the_scanners_reason(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}},
               site_yaml="name: [unclosed\n")
    assert "judged fragile by the scanner: camera or recorder (TCP 554 open)" in row


def test_a_device_that_is_not_fragile_says_no_and_no_reason(tmp_path):
    row = _row(tmp_path, UNKNOWN_CAM, {"192.0.2.31": {"signature": "camera-ports", "why": "x"}})
    assert row.endswith("<dd>no")
    assert "scanner" not in row and "site" not in row


def test_the_why_text_is_escaped(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.31": {"signature": "camera-ports",
                                                      "why": "<script>x</script>"}})
    assert "<script>" not in row and "&lt;script&gt;" in row


def test_fragile_reason_odd_entries():
    from scanengine.scope import Net
    nets = (Net("192.0.2.50/32"),)
    assert fragile_reason({}, nets, [SITE_NETS_ADDR]) == "listed fragile by this site"   # NEXT 533
    assert fragile_reason({"192.0.2.9": "junk"}, nets, ["192.0.2.9"]) == \
        "judged fragile by the scanner: signature not recorded"
    assert fragile_reason({"192.0.2.9": {"signature": 5, "why": 7}}, nets, ["192.0.2.9"]) == \
        "judged fragile by the scanner: signature not recorded"
    for odd in ([], {}, ["ports-fallback"]):                # unhashable: never a TypeError
        assert fragile_reason({"192.0.2.9": {"signature": odd}}, nets, ["192.0.2.9"]) == \
            "judged fragile by the scanner: signature not recorded"
    assert fragile_reason({"192.0.2.9": {"signature": "x"}}, nets, [None, 3, "192.0.2.8"]) is None
    assert fragile_reason(None, (), ["not an address"]) is None


def test_classification_failed_says_the_check_could_not_run_and_never_its_message(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.30": {"signature": "classification-failed",
                                                      "why": "classification failed: /secret/path"}})
    assert "treated as fragile because the check that judges hosts could not run" in row
    assert "/secret/path" not in row


def test_a_real_signature_beats_a_fallback_on_an_earlier_address(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.30": {"signature": "ports-fallback", "why": "x"},
                                       "192.0.2.31": {"signature": "camera-ports",
                                                      "why": "TCP 554 open"}})
    assert "judged fragile by the scanner: camera or recorder (TCP 554 open)" in row
    assert "did not finish" not in row


def test_two_real_signatures_name_the_first_address_in_the_devices_order(tmp_path):
    dev = {**FRAGILE_CAM, "ips": ["192.0.2.31", "192.0.2.30"]}
    row = _row(tmp_path, dev, {"192.0.2.30": {"signature": "printer-ports", "why": "TCP 9100 open"},
                               "192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}})
    assert "camera or recorder (TCP 554 open)" in row and "printer" not in row


def test_a_device_with_no_ips_is_judged_by_its_id(tmp_path):
    dev = {**FRAGILE_CAM, "ips": []}
    row = _row(tmp_path, dev, {"192.0.2.30": {"signature": "camera-ports", "why": "TCP 554 open"}})
    assert "judged fragile by the scanner: camera or recorder" in row


def test_a_site_listed_device_that_is_not_fragile_still_says_no(tmp_path):
    row = _row(tmp_path, {**SITE_HOST, "fragile": False}, {})
    assert row.endswith("<dd>no") and "site" not in row


def test_the_row_reads_as_one_sentence(tmp_path):
    row = _row(tmp_path, FRAGILE_CAM, {"192.0.2.31": {"signature": "camera-ports",
                                                      "why": "TCP 554 open"}})
    assert "(TCP 554 open);\n      probes were limited" in row
