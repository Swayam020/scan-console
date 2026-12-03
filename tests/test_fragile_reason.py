"""report.fragile_reason (NEXT 54 (c), DQ2): why a device is fragile, as the report says it. The cases the old console host
page pinned through its Fragile row (tests/test_web_host_fragile_why.py, removed with the page, NEXT 458a), kept on the
function the report still calls (scanengine/report.py). The site's own scope.fragile wins (an address on both lists is
the site's); otherwise the scanner's signature and its why for the first of the device's addresses the run's auto set
holds; a fallback says what could not finish; a fragile device neither list explains is None. RFC 5737 addresses only."""
from scanengine.report import fragile_reason
from scanengine.scope import Net

SITE_NETS = (Net("192.0.2.50/32"),)
CAM_IPS = ["192.0.2.30", "192.0.2.31"]


def test_a_site_listed_host_says_the_site_lists_it():
    assert fragile_reason({}, SITE_NETS, ["192.0.2.50"]) == "listed fragile by this site (scope.fragile)"


def test_an_address_on_both_lists_is_the_sites():
    got = fragile_reason({"192.0.2.50": {"signature": "camera-ports", "why": "TCP 554 open"}}, SITE_NETS, ["192.0.2.50"])
    assert got.startswith("listed fragile by this site") and "scanner" not in got


def test_a_device_with_one_site_listed_address_is_the_sites():
    got = fragile_reason({"192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}}, SITE_NETS,
                         ["192.0.2.31", "192.0.2.50"])
    assert got.startswith("listed fragile by this site") and "scanner" not in got


def test_an_auto_host_names_the_signature_and_why():
    got = fragile_reason({"192.0.2.31": {"signature": "ot-ics-ports", "why": "TCP 502 open"}}, SITE_NETS, CAM_IPS)
    assert "judged fragile by the scanner: OT, ICS or building control (TCP 502 open)" in got


def test_a_fallback_says_what_could_not_finish():
    got = fragile_reason({"192.0.2.30": {"signature": "ports-fallback", "why": "signature ports not listed"}}, SITE_NETS,
                         CAM_IPS)
    assert "treated as fragile because the extra port listing the check needs did not finish" in got


def test_neither_list_explains_it_is_none():
    for auto in (None, {}, ["192.0.2.30"], "x", 7):
        assert fragile_reason(auto, SITE_NETS, CAM_IPS) is None, auto


def test_with_no_site_list_the_scanners_reason_stands():
    got = fragile_reason({"192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}}, (), CAM_IPS)
    assert "judged fragile by the scanner: camera or recorder (TCP 554 open)" in got


def test_fragile_reason_odd_entries():
    assert fragile_reason({}, SITE_NETS, ["192.0.2.50"]) == "listed fragile by this site (scope.fragile)"
    assert fragile_reason({"192.0.2.9": "junk"}, SITE_NETS, ["192.0.2.9"]) == \
        "judged fragile by the scanner: signature not recorded"
    assert fragile_reason({"192.0.2.9": {"signature": 5, "why": 7}}, SITE_NETS, ["192.0.2.9"]) == \
        "judged fragile by the scanner: signature not recorded"
    for odd in ([], {}, ["ports-fallback"]):                # unhashable: never a TypeError
        assert fragile_reason({"192.0.2.9": {"signature": odd}}, SITE_NETS, ["192.0.2.9"]) == \
            "judged fragile by the scanner: signature not recorded"
    assert fragile_reason({"192.0.2.9": {"signature": "x"}}, SITE_NETS, [None, 3, "192.0.2.8"]) is None
    assert fragile_reason(None, (), ["not an address"]) is None


def test_classification_failed_says_the_check_could_not_run_and_never_its_message():
    got = fragile_reason({"192.0.2.30": {"signature": "classification-failed", "why": "classification failed: /secret/path"}},
                         SITE_NETS, CAM_IPS)
    assert "treated as fragile because the check that judges hosts could not run" in got
    assert "/secret/path" not in got


def test_a_real_signature_beats_a_fallback_on_an_earlier_address():
    got = fragile_reason({"192.0.2.30": {"signature": "ports-fallback", "why": "x"},
                          "192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}}, SITE_NETS, CAM_IPS)
    assert "judged fragile by the scanner: camera or recorder (TCP 554 open)" in got and "did not finish" not in got


def test_two_real_signatures_name_the_first_address_in_the_devices_order():
    got = fragile_reason({"192.0.2.30": {"signature": "printer-ports", "why": "TCP 9100 open"},
                          "192.0.2.31": {"signature": "camera-ports", "why": "TCP 554 open"}}, SITE_NETS,
                         ["192.0.2.31", "192.0.2.30"])
    assert "camera or recorder (TCP 554 open)" in got and "printer" not in got
