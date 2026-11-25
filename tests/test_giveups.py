"""GIVEUP-1 task 1: the tools' own give-up lines, parsed from the logs the guard wrote (spec §2)."""
from scanengine import giveups

PLAIN = "[INF] Skipped 192.0.2.9:80 from target list as found unresponsive 30 times\n"
PERM = ('[WRN] Skipped 192.0.2.9:443 from target list as found unresponsive permanently: '
        'address=198.51.100.7:8080 url=http://example.com/x cause="port closed or filtered" '
        'chain="no route to host"\n')
UNINTERESTING = "[INF] Skipped 192.0.2.9:80 from parameter list as uninteresting\n"
NMAP = ("Starting Nmap 7.993 ( https://nmap.org ) at 2026-11-25 10:00 IST\n"
        "Warning: 192.0.2.5 giving up on port because retransmission cap hit (1).\n")


def test_nuclei_plain_line_gives_ip_port():
    assert giveups.parse_nuclei(PLAIN) == [("192.0.2.9", 80)]


def test_nuclei_permanent_line_takes_first_token_only():
    # address= and the URL repeat other hosts later in the line: only the token after "Skipped" counts
    assert giveups.parse_nuclei(PERM) == [("192.0.2.9", 443)]


def test_nuclei_uninteresting_line_is_not_a_give_up():
    assert giveups.parse_nuclei(UNINTERESTING) == []


def test_nuclei_scheme_and_path_are_stripped():
    line = "Skipped http://192.0.2.9:8080/x from target list as found unresponsive 30 times\n"
    assert giveups.parse_nuclei(line) == [("192.0.2.9", 8080)]


def test_nmap_line_gives_ip():
    assert giveups.parse_nmap(NMAP) == ["192.0.2.5"]


def test_line_not_a_target_is_unattributed():
    rows, unattributed = giveups.attribute([("192.0.2.9", 80), ("203.0.113.1", 80)],
                                           {("192.0.2.9", 80)})
    assert rows == [("192.0.2.9", 80)] and unattributed == 1


def test_attribute_counts_a_service_once():
    rows, unattributed = giveups.attribute([("192.0.2.9", 80), ("192.0.2.9", 80)],
                                           {("192.0.2.9", 80)})
    assert rows == [("192.0.2.9", 80)] and unattributed == 0


def test_version_mismatch_or_none_reads_not_checked():
    assert giveups.version_check("nuclei", "3.12.0") == "not checked for this version (nuclei 3.12.0)"
    assert giveups.version_check("nuclei", None) == "not checked for this version (nuclei unknown)"
    assert giveups.version_check("nuclei", "3.11.1") is None
    assert all(isinstance(v, tuple) and v for v in giveups.REGEX_VERSIONS.values())   # verified-version LISTS
    assert giveups.version_check("nmap", "7.993") is None


def test_nmap_parses_from_the_last_banner_only():
    first = NMAP.replace("192.0.2.5", "192.0.2.6")
    log = first + NMAP.split("\n", 1)[0] + "\nHost done, nothing to report\n"
    assert giveups.parse_nmap(giveups.last_attempt(log)) == []        # the retry was clean
    assert giveups.parse_nmap(giveups.last_attempt(first + NMAP)) == ["192.0.2.5"]
    assert giveups.last_attempt("no banner here\n") == "no banner here\n"


def test_gave_up_hosts_is_hidden_in_engine_and_console():
    from pathlib import Path
    import re
    from scanengine.run import COUNTS_NOT_SHOWN
    assert "gave_up_hosts" in COUNTS_NOT_SHOWN
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "app.js").read_text(encoding="utf-8")
    listed = set(re.findall(r'"([^"]+)"', re.search(r"const HIDDEN_COUNTS = \[([^\]]*)\]", js).group(1)))
    assert "gave_up_hosts" in listed


def test_run_schema_is_the_minor_that_adds_scan_link_and_give_up_keys():
    from scanengine.run import RUN_SCHEMA
    assert RUN_SCHEMA.startswith("1.") and int(RUN_SCHEMA.split(".")[1]) >= 4


# --- M1: every pattern is anchored to the start of a line (a device's own text cannot steer a count) ----

def test_injected_banner_in_a_device_field_does_not_hide_a_give_up():
    log = (NMAP + "80/tcp open http Foo httpd (Starting Nmap x)\n")
    assert giveups.parse_nmap(giveups.last_attempt(log)) == ["192.0.2.5"]


def test_injected_warning_in_a_device_field_does_not_invent_a_give_up():
    log = NMAP.split("\n")[0] + "\n80/tcp open http Foo (Warning: 192.0.2.6 giving up on port because retransmission cap hit (1).)\n"
    assert giveups.parse_nmap(giveups.last_attempt(log)) == []


def test_injected_nuclei_skipped_in_a_device_field_is_not_a_give_up():
    line = '[INF] Found title "x Skipped 192.0.2.7:80 from target list as found unresponsive 30 times"\n'
    assert giveups.parse_nuclei(line) == []
    assert giveups.parse_nuclei("[WRN] " + PLAIN.split("] ", 1)[1]) == [("192.0.2.9", 80)]
    assert giveups.parse_nuclei(PLAIN.split("] ", 1)[1]) == [("192.0.2.9", 80)]      # no level prefix


def test_rows_carry_times_or_cap():
    assert giveups.parse_nuclei_rows(PLAIN) == [("192.0.2.9", 80, 30)]
    assert giveups.parse_nuclei_rows(PERM) == [("192.0.2.9", 443, "permanent")]
    assert giveups.parse_nmap_rows(NMAP) == [("192.0.2.5", 1)]
