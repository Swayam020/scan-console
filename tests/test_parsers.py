import ipaddress
import json
import logging

import pytest
from helpers import nmap_xml, xhost, xport, xscript

from scanengine import oui
from scanengine.parsers import nuclei_lines, parse_ip_neigh, parse_nmap, parse_nuclei


def test_parse_nmap_open_ports_scripts_and_cert(tmp_path):
    cert = xscript("ssl-cert", "Subject: commonName=AnyDesk Client",
                   '<elem key="sha1">3ddf1432</elem><elem key="md5">1c76</elem>')
    xml = nmap_xml(
        xhost("192.0.2.5", ports=xport(7070, "realserver", scripts=cert)
              + xport(22, "ssh", "OpenSSH", state="closed"),
              hostscripts=xscript("nbstat", "NetBIOS name: PC1, NetBIOS user: <unknown>")),
        xhost("192.0.2.6", state="down"))
    (tmp_path / "x.xml").write_text(xml)
    hosts = parse_nmap(tmp_path / "x.xml")
    assert hosts["192.0.2.6"]["state"] == "down"
    port, = hosts["192.0.2.5"]["ports"]
    assert (port["port"], port["service"], port["cert_sha1"]) == (7070, "realserver", "3ddf1432")
    assert port["scripts"]["ssl-cert"].startswith("Subject:")
    assert hosts["192.0.2.5"]["hostscripts"]["nbstat"].startswith("NetBIOS name: PC1")


def test_parse_nmap_skips_a_host_whose_ipv4_is_not_an_address(tmp_path):
    """parse_nmap took its address straight from the XML, where every other parser checks it with
    `_ipv4` first (audit 12): a tampered discover.xml must not smuggle a string into hosts.json,
    where the next guard call would only refuse it and fail the stage — so a host that is not a
    plain IPv4 is not a host at all."""
    xml = nmap_xml(
        xhost("192.0.2.5", ports=xport(22, "ssh")),
        '<host><status state="up"/>'
        '<address addr="192.0.2.5; rm -rf /" addrtype="ipv4"/>'
        f"<ports>{xport(22, 'ssh')}</ports></host>",
        '<host><status state="up"/><address addr="0x7f000001" addrtype="ipv4"/><ports/></host>',
        '<host><status state="up"/><address addrtype="ipv4"/><ports/></host>')
    (tmp_path / "x.xml").write_text(xml)
    hosts = parse_nmap(tmp_path / "x.xml")
    assert list(hosts) == ["192.0.2.5"]
    assert hosts["192.0.2.5"]["ports"][0]["port"] == 22


def test_parse_ip_neigh_never_reads_a_permanent_entry():
    # ONECLICK-3: only the one-click gateway lookup accepts PERMANENT; host discovery does not
    assert parse_ip_neigh("192.0.2.5 dev wlo1 lladdr aa:bb:cc:dd:ee:01 PERMANENT\n", {"192.0.2.5"}) == {}


def test_parse_ip_neigh_keeps_live_wanted_only():
    text = ("192.0.2.5 dev wlo1 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
            "192.0.2.6 dev wlo1 lladdr aa:bb:cc:dd:ee:02 STALE\n"
            "192.0.2.7 dev wlo1  FAILED\n"
            "198.51.100.9 dev wlo1 lladdr aa:bb:cc:dd:ee:03 REACHABLE\n")
    assert parse_ip_neigh(text, {"192.0.2.5", "192.0.2.6", "192.0.2.7"}) == {
        "192.0.2.5": "aa:bb:cc:dd:ee:01", "192.0.2.6": "aa:bb:cc:dd:ee:02"}


def test_parse_nuclei(tmp_path):
    line = {"template-id": "rdweb-panel", "info": {"name": "RD Web", "severity": "info"},
            "host": "https://192.0.2.5:443", "ip": "192.0.2.5", "port": "443",
            "matched-at": "https://192.0.2.5:443/RDWeb", "extracted-results": ["x"]}
    (tmp_path / "n.jsonl").write_text(json.dumps(line) + "\n\n")
    assert parse_nuclei(tmp_path / "n.jsonl") == [{
        "template": "rdweb-panel", "severity": "info", "name": "RD Web", "ip": "192.0.2.5",
        "port": 443, "matched": "https://192.0.2.5:443/RDWeb", "extracted": ["x"],
        "tags": [], "cve_ids": []}]   # NEXT 354: two additive keys


def test_parse_nuclei_missing_file_is_empty(tmp_path):
    assert parse_nuclei(tmp_path / "none.jsonl") == []


def test_parse_nuclei_skips_torn_and_unusable_lines(tmp_path):
    """A run stopped mid-write leaves a half-written last line; it must not sink the run."""
    good = {"template-id": "tech-detect", "info": {"severity": "info", "name": "t"},
            "host": "http://192.0.2.5:80", "ip": "192.0.2.5", "port": "80"}
    (tmp_path / "n.jsonl").write_text("\n".join([
        json.dumps(good), '{"template-id": "x", "inf', "[1]",
        json.dumps({"info": {"severity": "info"}}),            # no template-id
        json.dumps({"template-id": "no-info", "info": "info"}),  # info is not a mapping
        ""]) + "\n")
    assert parse_nuclei(tmp_path / "n.jsonl") == [{
        "template": "tech-detect", "severity": "info", "name": "t", "ip": "192.0.2.5",
        "port": 80, "matched": "http://192.0.2.5:80", "extracted": [], "tags": [], "cve_ids": []}]


def test_nuclei_lines_counts_the_lines_that_held_no_finding(tmp_path):
    """Item 5: the web stage publishes this count, so the torn line above is a number of its own
    and not just a findings total that quietly came out smaller."""
    good = {"template-id": "tech-detect", "info": {"severity": "info", "name": "t"},
            "host": "http://192.0.2.5:80", "ip": "192.0.2.5", "port": "80"}
    (tmp_path / "n.jsonl").write_text("\n".join([
        json.dumps(good), '{"template-id": "x", "inf', "[1]",
        json.dumps({"info": {"severity": "info"}}),            # no template-id
        ""]) + "\n")
    results, dropped = nuclei_lines(tmp_path / "n.jsonl")
    assert [f["template"] for f in results] == ["tech-detect"]
    assert dropped == 3                                   # torn, not JSON, no template-id
    assert nuclei_lines(tmp_path / "none.jsonl") == ([], 0)   # no file: nothing, dropped nothing


def test_oui_vendor(tmp_path):
    csv_path = tmp_path / "oui.csv"
    csv_path.write_text("Registry,Assignment,Organization Name,Organization Address\n"
                        'MA-L,00090F,"Fortinet, Inc.",addr\n')
    table = oui.load_oui(csv_path)
    assert oui.vendor("00:09:0f:09:01:02", table) == "Fortinet, Inc."
    assert oui.vendor("02:11:22:33:44:55", table) == oui.PRIVATE      # locally administered
    assert oui.vendor("00:11:22:33:44:55", table) == "Unknown vendor"
    assert oui.vendor("", table) == ""


# --- naabu (M5 Task 2) ----------------------------------------------------------------------
from helpers import FIXTURES                                       # noqa: E402
from scanengine.parsers import jsonl, parse_naabu                  # noqa: E402


def test_parse_naabu_sorts_and_dedupes_and_skips_torn_lines():
    # the recorded shape: {"ip","port": int,"protocol","tls","timestamp"} per line; the fixture
    # also holds a duplicate, a string port, a garbage line, a list, an out-of-range port and a
    # line cut off mid-write
    assert parse_naabu(FIXTURES / "m5" / "naabu.json") == {
        "192.0.2.2": [22, 445], "192.0.2.3": [443, 8080]}


def test_jsonl_counts_what_it_could_not_use():
    objs, bad = jsonl(FIXTURES / "m5" / "naabu.json")
    assert len(objs) == 6 and bad == 3          # garbage, the list, the torn last line


def test_parse_naabu_of_a_missing_file_is_empty(tmp_path):
    # naabu writes no -o file at all when it finds nothing open
    assert parse_naabu(tmp_path / "naabu.json") == {}


# --- arp-scan and the scanner's own addresses (M5 Task 3) ----------------------------------
from scanengine.parsers import parse_arp_scan, parse_ip_addr        # noqa: E402


def test_parse_arp_scan_keeps_the_first_reply_and_skips_noise():
    # --plain --quiet: "<ip>\t<mac>" per reply; a duplicate reply (DUP) keeps the first MAC, and
    # banner/warning lines, bad MACs and bad addresses are ignored
    text = (FIXTURES / "m5" / "arp-scan.txt").read_text()
    assert parse_arp_scan(text) == {"192.0.2.3": "00:11:22:33:44:03",
                                    "192.0.2.2": "00:11:22:33:44:02"}


def test_parse_ip_addr_maps_each_address_to_its_interface_and_subnet():
    text = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
            "3: wlp2s0    inet 192.0.2.6/24 brd 192.0.2.255 scope global dynamic wlp2s0\\       "
            "valid_lft 85000sec preferred_lft 85000sec\n"
            "7: tailscale0    inet 100.64.0.9/32 scope global tailscale0\n"
            "garbage line\n")
    got = parse_ip_addr(text)
    assert got["192.0.2.6"] == ("wlp2s0", ipaddress.IPv4Network("192.0.2.0/24"))
    assert got["100.64.0.9"] == ("tailscale0", ipaddress.IPv4Network("100.64.0.9/32"))
    assert len(got) == 3


# --- NetExec smb (M5 Task 4) ---------------------------------------------------------------
from scanengine.parsers import parse_nxc_smb                         # noqa: E402


def _nxc_log(variant: str) -> str:
    text = (FIXTURES / "m5" / "nxc-smb.log").read_text()
    if variant == "crlf":
        return text.replace("\n", "\r\n")
    if variant == "repeated":           # csec-f6: an identical second line for a host is still that host
        return text + "".join(line + "\n" for line in text.splitlines() if "(signing:" in line)
    return text


@pytest.mark.parametrize("variant", ["as-is", "crlf", "repeated"])
def test_parse_nxc_smb_reads_host_lines_through_colour_and_suffixes(variant):
    got = parse_nxc_smb(_nxc_log(variant))
    assert got["192.0.2.10"] == {"name": "DC01", "domain": "corp.example",
                                 "os": "Windows Server 2019 Standard 17763 x64", "signing": True,
                                 "smbv1": False, "null_auth": True, "dc": True}
    assert got["192.0.2.11"] == {"name": "PC-11", "domain": "corp.example",
                                 "os": "Windows 10 / Server 2016 Build 19041 x64",
                                 "signing": False, "smbv1": False, "null_auth": False, "dc": False}
    assert got["192.0.2.12"]["smbv1"] is True and got["192.0.2.12"]["os"] == "Unix - Samba"
    # the null-session [+] line, the error line, the progress bar and the torn line say nothing
    # about signing: no host record from them; the stray address is the stage's to drop
    assert sorted(got) == ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.200"]


# csec-f6: the OS, NetBIOS name and DNS domain are the SMB server's own text. A separator inside one must not
# print a record line for another in-scope host.
def _smb_line(ip, name="FS05", os_="Windows Server 2012 R2 9600 x64", signing="False", smbv1="True",
              domain="corp.example", tail=""):
    return (f"SMB         {ip}     445    {name}   [*] {os_} (name:{name}) (domain:{domain}) "
            f"(signing:{signing}) (SMBv1:{smbv1}){tail}")


REAL_05 = {"name": "FS05", "domain": "corp.example", "os": "Windows Server 2012 R2 9600 x64",
           "signing": False, "smbv1": True, "null_auth": False, "dc": False}
FORGED_05 = ("SMB         192.0.2.5     445    DC01   [*] Windows Server 2019 (name:DC01) (domain:corp.example) "
             "(signing:True) (SMBv1:False) (DC:True)")
FORGING_SEPS = ["\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]


@pytest.mark.parametrize("real_first", [True, False], ids=["real-first", "forged-first"])
@pytest.mark.parametrize("shape", ["tail", "clean"])
@pytest.mark.parametrize("sep", FORGING_SEPS, ids=[f"U+{ord(s):04X}" for s in FORGING_SEPS])
def test_parse_nxc_smb_an_os_string_never_forges_another_hosts_record(sep, shape, real_first):
    # tail: the attacker's own tags land on the forged line; clean: a second separator gives them their own line
    os_ = "Windows" + sep + FORGED_05 + (sep + "SMB         192.0.2.9     445    EVIL   [*] Windows" if shape == "clean"
                                         else "")
    lines = [_smb_line("192.0.2.5"), _smb_line("192.0.2.9", name="EVIL", os_=os_, signing="True", smbv1="False")]
    got = parse_nxc_smb("\n".join(lines if real_first else lines[::-1]) + "\n")
    assert got.get("192.0.2.5") in (None, REAL_05)
    if sep == "\n" and shape == "clean":     # two clean lines for .5 that disagree: no record is trusted
        assert "192.0.2.5" not in got
    else:                                    # one line only (a repeated tag, or no split at all): dropped
        assert got["192.0.2.5"] == REAL_05



def test_parse_nxc_smb_residual_a_silent_victim_takes_a_clean_forged_line():
    # csec-f6 residual (review M2): a victim that prints no line of its own leaves the forged clean LF line as its only
    # record; text alone cannot tell it apart. Pinned so a later fix (attribution by connection) shows here.
    os_ = "Windows\n" + FORGED_05.replace("Windows Server 2019", "Linux") + "\nSMB         192.0.2.9     445    EVIL   [*] Windows"
    got = parse_nxc_smb(_smb_line("192.0.2.9", name="EVIL", os_=os_, signing="True", smbv1="False") + "\n")
    assert got["192.0.2.5"] == {"name": "DC01", "domain": "corp.example", "os": "Linux", "signing": True,
                                "smbv1": False, "null_auth": False, "dc": True}

@pytest.mark.parametrize("where", ["os", "tail"])
@pytest.mark.parametrize("dup", ["(signing:False)", "(name:OTHER)", "(domain:other)", "(SMBv1:True)", "(DC:False)",
                                 "(dc:True)", "(Null Auth:False)"])
def test_parse_nxc_smb_drops_a_line_that_repeats_a_tag(dup, where, caplog):
    tail = " (Null Auth:True) (DC:True)"
    line = (_smb_line("192.0.2.7", os_=f"Windows Server 2016 {dup}", tail=tail) if where == "os"
            else _smb_line("192.0.2.7", tail=f"{tail} {dup}"))
    with caplog.at_level(logging.WARNING, logger="scanengine.parsers"):
        got = parse_nxc_smb(line + "\n" + _smb_line("192.0.2.8") + "\n")
    assert "192.0.2.7" not in got and got["192.0.2.8"] == REAL_05
    assert "192.0.2.7" in caplog.text and "Windows" not in caplog.text and "OTHER" not in caplog.text


@pytest.mark.parametrize("other", [{"signing": "True"}, {"smbv1": "False"}, {"os_": "Linux"}, {"name": "DC01"},
                                   {"domain": "other.example"}, {"tail": " (DC:True)"}, {"tail": " (Null Auth:True)"}],
                         ids=["signing", "smbv1", "os", "name", "domain", "dc", "null-auth"])
def test_parse_nxc_smb_gives_no_record_to_an_ip_whose_lines_disagree(other, caplog):
    real, odd = _smb_line("192.0.2.5"), _smb_line("192.0.2.5", **other)
    with caplog.at_level(logging.WARNING, logger="scanengine.parsers"):
        got = parse_nxc_smb("\n".join([real, odd, real, _smb_line("192.0.2.8")]) + "\n")
    assert "192.0.2.5" not in got and got["192.0.2.8"] == REAL_05     # a later agreeing line does not bring it back
    assert "192.0.2.5" in caplog.text and "Windows" not in caplog.text and "Linux" not in caplog.text


@pytest.mark.parametrize("line, field, want", [
    (_smb_line("192.0.2.6", name="DC\x0701"), "name", "DC 01"),
    (_smb_line("192.0.2.6", name="N" * 300), "name", "N" * 200),
    (_smb_line("192.0.2.6", name="\x01\x02"), "name", ""),
    ("SMB  192.0.2.6  445  PC\x0112  [*] Windows (name:) (domain:d) (signing:True) (SMBv1:False)", "name", "PC 12"),
    (_smb_line("192.0.2.6", domain="corp\u202eexample"), "domain", "corp example"),
    (_smb_line("192.0.2.6", domain="d" * 300), "domain", "d" * 200),
    (_smb_line("192.0.2.6", os_="Windows\x00Server\u200b2019\x9b31m x64"), "os", "Windows Server 2019 31m x64"),
    (_smb_line("192.0.2.6", os_="W" * 300), "os", "W" * 200),
], ids=["name-ctrl", "name-long", "name-only-ctrl", "name-column", "domain-bidi", "domain-long", "os-ctrl", "os-long"])
def test_parse_nxc_smb_scrubs_and_bounds_the_servers_text(line, field, want):
    assert parse_nxc_smb(line + "\n")["192.0.2.6"][field] == want


# --- httpx (M5 Task 5) -----------------------------------------------------------------------
from scanengine.parsers import parse_httpx                           # noqa: E402


def test_parse_httpx_casts_the_port_and_drops_failed_and_torn_rows():
    rows = parse_httpx(FIXTURES / "m5" / "httpx.json")
    assert rows[0] == {"ip": "192.0.2.2", "port": 80, "scheme": "http", "url": "http://192.0.2.2:80",
                       "status": 200, "title": "Router Login", "webserver": "nginx/1.18.0",
                       "tech": ["Nginx:1.18.0"]}
    # no title / server / tech from the server: empty, never absent
    assert rows[1] == {"ip": "192.0.2.2", "port": 443, "scheme": "https",
                       "url": "https://192.0.2.2:443", "status": 302, "title": "", "webserver": "",
                       "tech": []}
    # failed:true (8080), a list, a non-numeric port and the torn last line are dropped
    assert [(r["ip"], r["port"]) for r in rows] == [("192.0.2.2", 80), ("192.0.2.2", 443),
                                                    ("192.0.2.3", 8443)]
    # scanned strings are untrusted: kept as text (the templates escape), bounded, strings only
    assert len(rows[2]["title"]) == 200 and rows[2]["tech"] == ["Apache HTTP Server"]


def test_parse_httpx_of_a_missing_file_is_empty(tmp_path):
    assert parse_httpx(tmp_path / "httpx.json") == []


from scanengine.parsers import httpx_pairs                          # noqa: E402


def test_httpx_pairs_counts_the_rows_that_came_to_nothing():
    """Item 14: a row httpx wrote that this parser cannot use is a web service missing from
    httpx.json's consumers, and it has to be countable: rows skipped + lines that were no object."""
    rows, dropped = httpx_pairs(FIXTURES / "m5" / "httpx.json")
    assert [(r["ip"], r["port"]) for r, _raw in rows] == [("192.0.2.2", 80), ("192.0.2.2", 443),
                                                          ("192.0.2.3", 8443)]
    # failed:true (8080), the non-numeric port, the list line and the torn last line
    assert dropped == 4
    # the raw object travels with its row, for the fields parse_httpx does not keep
    assert rows[0][1]["status_code"] == 200
    # parse_httpx is the same rows without the count, for a caller that only wants the rows
    assert parse_httpx(FIXTURES / "m5" / "httpx.json") == [row for row, _raw in rows]


def test_httpx_pairs_of_a_missing_file_is_no_rows_and_nothing_dropped(tmp_path):
    assert httpx_pairs(tmp_path / "httpx.json") == ([], 0)


def test_httpx_pairs_counts_a_port_of_two_numbers_as_a_dropped_row(tmp_path):
    """The trigger: httpx writes "port": "443,443" for one host, and that web service used to
    disappear from every consumer of httpx.json without a trace."""
    (tmp_path / "httpx.json").write_text(json.dumps(
        {"url": "https://198.51.100.7:443", "host": "198.51.100.7", "port": "443,443",
         "scheme": "https"}) + "\n")
    assert httpx_pairs(tmp_path / "httpx.json") == ([], 1)


# --- a merged name row: the ip stays, the name is added (domain targets Task 6) -----------------

def test_a_row_with_a_name_keeps_the_ip_and_gains_the_name(tmp_path):
    """One row of a name's own httpx call, as the web stage's merge writes it back: the name URL is
    the service and the name says whose it is, while the vetted address stays the ip (a device is
    still a device, and the reports and the carry still know which one served this)."""
    (tmp_path / "httpx.json").write_text(json.dumps(
        {"url": "https://app.example.com:443", "host": "198.51.100.9", "port": "443",
         "scheme": "https", "name": "app.example.com", "status_code": 200}) + "\n")
    assert parse_httpx(tmp_path / "httpx.json") == [
        {"ip": "198.51.100.9", "port": 443, "scheme": "https",
         "url": "https://app.example.com:443", "status": 200, "title": "", "webserver": "",
         "tech": [], "name": "app.example.com"}]


def test_a_name_that_is_not_a_plain_hostname_is_ignored(tmp_path):
    """The name goes into a URL a later consumer rebuilds, so anything that is not an already
    normalised multi-label hostname is no name at all — and no reason to lose the service."""
    for bad in ("App.Example.com", "app.example.com/path", 7):
        (tmp_path / "httpx.json").write_text(json.dumps(
            {"url": "https://app.example.com:443", "host": "198.51.100.9", "port": "443",
             "scheme": "https", "name": bad}) + "\n")
        rows, dropped = httpx_pairs(tmp_path / "httpx.json")
        assert dropped == 0 and len(rows) == 1        # the row is kept, only the name is refused
        assert rows[0][0]["name"] is None and rows[0][0]["ip"] == "198.51.100.9"


def test_a_one_letter_first_label_is_a_name_and_an_edge_hyphen_is_not(tmp_path):
    """The parser's idea of a name is the grammar's: every label 1-63 characters, no hyphen at
    either edge. `a.example.com` is a run target the grammar pins, so its row keeps the name; a
    label with an edge hyphen is no name, and the row is kept without one."""
    for name, kept in (("a.example.com", "a.example.com"), ("app.x.example.com", "app.x.example.com"),
                       ("app.-x.example.com", None), ("app.example-.com", None)):
        (tmp_path / "httpx.json").write_text(json.dumps(
            {"url": "https://198.51.100.9:443", "host": "198.51.100.9", "port": "443",
             "scheme": "https", "name": name}) + "\n")
        rows, dropped = httpx_pairs(tmp_path / "httpx.json")
        assert dropped == 0 and rows[0][0]["name"] == kept, name


def test_a_row_without_a_name_is_unchanged(tmp_path):
    """A row httpx wrote for a bare-address probe: the keys it has had since before names existed,
    and no `name` key at all — a consumer must not have to ask which of the two it met."""
    (tmp_path / "httpx.json").write_text(json.dumps(
        {"url": "http://198.51.100.9:80", "host": "198.51.100.9", "port": "80",
         "scheme": "http"}) + "\n")
    assert parse_httpx(tmp_path / "httpx.json") == [
        {"ip": "198.51.100.9", "port": 80, "scheme": "http", "url": "http://198.51.100.9:80",
         "status": None, "title": "", "webserver": "", "tech": []}]


# --- testssl.sh (M5 Task 6) ------------------------------------------------------------------
from scanengine.parsers import parse_testssl                         # noqa: E402


def test_parse_testssl_keeps_offered_legacy_protocols_and_real_weaknesses_only():
    rows = parse_testssl(FIXTURES / "m5" / "testssl.json")
    assert [(r["id"], r["severity"]) for r in rows] == [
        ("SSLv3", "HIGH"), ("TLS1", "LOW"),                         # offered, any severity
        ("secure_client_renego", "MEDIUM"), ("BREACH", "MEDIUM"), ("POODLE_SSL", "HIGH"),
        ("RC4", "CRITICAL")]
    poodle = rows[4]
    assert poodle == {"port": 443, "id": "POODLE_SSL", "kind": "vulnerability", "severity": "HIGH",
                      "finding": "VULNERABLE, uses SSLv3+CBC", "cve": "CVE-2014-3566"}
    assert rows[0]["kind"] == "protocol" and rows[0]["cve"] == ""
    # never: certificate trust on self-signed internal devices, the grade, headers, the IP
    # warning, LOW weaknesses, "not offered" protocols, rows without a finding, non-objects
    kept = {r["id"] for r in rows}
    assert not kept & {"cert_chain_of_trust", "cert_expirationStatus", "overall_grade", "HSTS",
                       "security_headers", "cmdline_ip-target", "SWEET32", "SSLv2", "TLS1_1"}


def test_parse_testssl_of_garbage_or_a_missing_file_is_empty(tmp_path):
    (tmp_path / "torn.json").write_text('[{"id": "SSLv3", "port": "443", "sever')
    (tmp_path / "obj.json").write_text('{"id": "SSLv3"}')
    for name in ("torn.json", "obj.json", "missing.json"):
        assert parse_testssl(tmp_path / name) == []


# --- ssh-audit (M5 Task 7) -------------------------------------------------------------------
from scanengine.parsers import parse_ssh_audit                       # noqa: E402


def test_parse_ssh_audit_reads_the_last_json_object_through_noise():
    got = parse_ssh_audit((FIXTURES / "m5" / "ssh-audit.log").read_text())
    assert got == {"software": "OpenSSH_8.9p1",
                   "fail": ["diffie-hellman-group1-sha1", "ecdh-sha2-nistp256", "ssh-rsa",
                            "3des-cbc", "hmac-sha1"],
                   "warn": 3, "cves": ["CVE-2021-41617"], "fingerprints": []}


def test_parse_ssh_audit_without_an_object_is_none():
    assert parse_ssh_audit("garbage\n[1, 2]\n{\"torn\": \n") is None
    assert parse_ssh_audit("") is None


def test_parse_nmap_captures_service_cpes_and_version(tmp_path):
    xml = nmap_xml(xhost("192.0.2.40", ports=xport(
        2222, "ssh", "WidgetD", version="9.9p9",
        cpes=("cpe:/a:acme:widget:9.9p9", "cpe:/o:example:os:1"))))
    (tmp_path / "x.xml").write_text(xml)
    port, = parse_nmap(tmp_path / "x.xml")["192.0.2.40"]["ports"]
    assert port["cpes"] == ["cpe:/a:acme:widget:9.9p9", "cpe:/o:example:os:1"]
    assert port["version"] == "9.9p9"
    assert port["product"] == "WidgetD 9.9p9"


def test_parse_nmap_port_without_cpe_has_empty_list(tmp_path):
    xml = nmap_xml(xhost("192.0.2.41", ports=xport(80, "http", "Acme")
                         + xport(81, "http", "Acme", cpes=("  ",))))
    (tmp_path / "x.xml").write_text(xml)
    ports = parse_nmap(tmp_path / "x.xml")["192.0.2.41"]["ports"]
    assert [(p["cpes"], p["version"]) for p in ports] == [([], ""), ([], "")]
    assert ports[0]["service"] == "http" and ports[0]["scripts"] == {} and ports[0]["cert_sha1"] is None
