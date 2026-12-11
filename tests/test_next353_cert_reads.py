"""NEXT 353 step 2 (pen 353-DESIGN-3D, option A): certificate findings for EVERY non-fragile TLS port from the ssl-cert
table nmap's -sV already writes (the `default` script set, grammar.NMAP_SCRIPTS). No argv change, no new host, no new probe,
0 s scan time. Pen rulings: `tls-cert-weak-key` = low (rsa/dsa < 2048, ec < 224; ANY dsa key is weak, with that reason in the
text); expired title "A service showed a certificate past its end date"; dates against the run's START only; httpx wins on
https ports (nmap adds the key size there); never two expired findings per port; a fragile host's port gives nothing, even
when a versions file names it by mistake; every cert field bounded and the HTML inert. Synthetic only: RFC 5737, example.com."""
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import FakeGuard, make_ctx, make_scope, tool_infos
from vuln_fixture import plant_run, vport

from scanengine import certs, grammar, inventory, parsers, report_plan
from scanengine.analyse import analyse
from scanengine.intensity import Intensity
from scanengine.stages import tls

REPO = Path(__file__).resolve().parents[1]
START = "2026-11-20T10:00:00+00:00"
PAST, SOON, LATER = "2025-01-01T00:00:00", "2026-11-25T10:00:00", "2030-01-01T00:00:00"
FRAGILE = "192.0.2.40"


# ---- helpers ----------------------------------------------------------------------------------------------------------------

def cert(not_after=LATER, key_type="rsa", key_bits=2048, self_signed=False, not_before="2024-01-01T00:00:00"):
    return {"not_before": not_before, "not_after": not_after, "key_type": key_type, "key_bits": key_bits,
            "self_signed": self_signed}


def cport(n, service, c=None):
    p = vport(n, service, "", "", [])
    if c is not None:
        p["cert"] = c
    return p


def hrow(ip, port=443, t=None):
    o = {"url": f"https://{ip}:{port}", "host": ip, "port": str(port), "scheme": "https", "status_code": 200,
         "title": "t", "webserver": "w", "tech": []}
    if t is not None:
        o["tls"] = t
    return o


def htls(not_after="2030-01-01T00:00:00Z", **kw):
    return {"not_before": "2024-01-01T00:00:00Z", "not_after": not_after, "subject_cn": "a.example.com",
            "issuer_cn": "Test CA", "mismatched": False, "self_signed": False, **kw}


def run_all(tmp_path, hosts, rows=(), *, started=START, stage=None):
    run = plant_run(tmp_path / "run", hosts)
    (run / "httpx.json").write_text("".join(json.dumps(r) + "\n" for r in rows))
    if started is not None:
        (run / "run.json").write_text(json.dumps({"started": started}))
    scope = make_scope(["192.0.2.0/24"], fragile=[FRAGILE])
    if stage is not None:                 # 353-S2: a stage (the tls stage, faked tools) runs on the planted run first
        stage(run, scope)
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(REPO / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns: []\n", encoding="utf-8")
    analyse(run, cfg, scope, {}, "192.0.2.0/24", "standard")
    return run, json.loads((run / "findings.json").read_text())


def mine(data, rule=None):
    return [f for f in data["findings"] if f["rule"].startswith("tls-cert-") and (rule is None or f["rule"] == rule)]


def kinds(data):
    return [(r["where"], k) for r in data["cert_notes"]["rows"] for k in r["kinds"]]


def lines(data):
    return certs.annex_block(data["cert_notes"])["not_checked"]


def xml_port(port=3389, service="ms-wbt-server", script=None):
    return (f'<port protocol="tcp" portid="{port}"><state state="open"/><service name="{service}"/>'
            f'{script or ""}</port>')


def ssl_cert(subject='<elem key="commonName">a.example.com</elem>', issuer='<elem key="commonName">Test CA</elem>',
             ktype="rsa", bits="2048", nb="2024-01-01T00:00:00", na="2030-01-01T00:00:00", output="Subject: commonName=a.example.com"):
    pub = (f'<elem key="type">{ktype}</elem>' if ktype is not None else "") + (f'<elem key="bits">{bits}</elem>' if bits is not None else "")
    val = (f'<elem key="notBefore">{nb}</elem>' if nb is not None else "") + (f'<elem key="notAfter">{na}</elem>' if na is not None else "")
    return (f'<script id="ssl-cert" output="{output}"><table key="subject">{subject}</table><table key="issuer">{issuer}</table>'
            f'<table key="pubkey">{pub}</table><elem key="sig_algo">sha256WithRSAEncryption</elem>'
            f'<table key="validity">{val}</table><elem key="sha1">0123456789abcdef0123456789abcdef01234567</elem></script>')


def parse_one(tmp_path, port_xml, ip="192.0.2.10"):
    p = tmp_path / "v.xml"
    p.write_text(f'<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
                 f'<ports>{port_xml}</ports></host></nmaprun>', encoding="utf-8")
    [port] = parsers.parse_nmap(p)[ip]["ports"]
    return port


# ---- argv: step 2 changed nothing; 353-S2 adds only testssl --server-defaults (gap-fill) and the forced --nodns min ------

def test_353s2_testssl_gains_only_server_defaults_and_the_nmap_scripts_are_as_on_main():
    """Pin moved by SPEC 353-S2 v2: the bare set gains --server-defaults and the guard's forced options gain --nodns min
    (tests/test_grammar_*.py); the default mass checks and nmap's script set stay exactly as they were."""
    assert grammar.TESTSSL_MASS_CHECKS == ("--protocols", "--vulnerable")
    assert grammar.GRAMMARS["testssl"].bare == frozenset({"--quiet", "--protocols", "--vulnerable", "--server-defaults"})
    assert grammar.NMAP_SCRIPTS == "default and not external and not ftp-bounce"


# ---- the parser keeps a bounded cert object ---------------------------------------------------------------------------------

def test_the_ssl_cert_table_becomes_a_bounded_cert_object(tmp_path):
    port = parse_one(tmp_path, xml_port(script=ssl_cert(bits="1024", na="2025-01-01T00:00:00")))
    assert port["cert"] == {"not_before": "2024-01-01T00:00:00", "not_after": "2025-01-01T00:00:00", "key_type": "rsa",
                            "key_bits": 1024, "self_signed": False}
    assert port["cert_sha1"] == "0123456789abcdef0123456789abcdef01234567"        # unchanged


def test_no_ssl_cert_script_means_no_cert_key(tmp_path):
    assert "cert" not in parse_one(tmp_path, xml_port(script='<script id="rdp-ntlm-info" output="x"/>'))
    (tmp_path / "b").mkdir()
    assert "cert" not in parse_one(tmp_path / "b", xml_port())


def test_self_signed_is_subject_equal_to_issuer_and_both_non_empty(tmp_path):
    same = '<elem key="commonName">a.example.com</elem><elem key="organizationName">Example</elem>'
    assert parse_one(tmp_path, xml_port(script=ssl_cert(subject=same, issuer=same)))["cert"]["self_signed"] is True
    (tmp_path / "b").mkdir()
    assert parse_one(tmp_path / "b", xml_port(script=ssl_cert(subject="", issuer="")))["cert"]["self_signed"] is False
    (tmp_path / "c").mkdir()
    other = '<elem key="commonName">a.example.com</elem><elem key="organizationName">Other</elem>'
    assert parse_one(tmp_path / "c", xml_port(script=ssl_cert(subject=same, issuer=other)))["cert"]["self_signed"] is False


@pytest.mark.parametrize("ktype,bits,na,want_type,want_bits,want_na", [
    ("rsa", "2048&lt;script&gt;", "2025-01-01T00:00:00", "rsa", None, "2025-01-01T00:00:00"),
    ("rsa", "99999999", "Can't parse; string is &quot;x&quot;", "rsa", None, None),
    ("&lt;b&gt;x", "0", "MISSING", "", None, None),
    ("RSA", "-5", "2025-01-01T00:00:00" + "9" * 300, "rsa", None, None),
    ("ed25519", "256", "2025-01-01T00:00:00+00:00", "ed25519", 256, "2025-01-01T00:00:00+00:00"),
    ("ec", "256", "2025-01-01T00:00:00Z", "ec", 256, "2025-01-01T00:00:00Z"),
    ("unknownalgo", "2048", "2025-13-45T99:99:99", "", 2048, None),
    (None, None, None, "", None, None),
])
def test_hostile_or_odd_xml_values_are_dropped_never_kept(tmp_path, ktype, bits, na, want_type, want_bits, want_na):
    c = parse_one(tmp_path, xml_port(script=ssl_cert(ktype=ktype, bits=bits, na=na)))["cert"]
    assert (c["key_type"], c["key_bits"], c["not_after"]) == (want_type, want_bits, want_na)
    assert set(c) == {"not_before", "not_after", "key_type", "key_bits", "self_signed"}
    assert type(c["self_signed"]) is bool and (c["key_bits"] is None or type(c["key_bits"]) is int)


def test_no_subject_or_issuer_text_is_kept_on_the_cert_object(tmp_path):
    evil = '<elem key="commonName">&lt;script&gt;alert(1)&lt;/script&gt;user:pw@x</elem>'
    c = parse_one(tmp_path, xml_port(script=ssl_cert(subject=evil, issuer=evil)))["cert"]
    blob = json.dumps(c)
    assert "script" not in blob and "pw@" not in blob and c["self_signed"] is True


def test_a_huge_subject_table_is_never_read_as_self_signed(tmp_path):
    many = "".join(f'<elem key="k{i}">v</elem>' for i in range(500))
    c = parse_one(tmp_path, xml_port(script=ssl_cert(subject=many, issuer=many)))["cert"]
    assert c["self_signed"] is False


# ---- inventory: per address, never for a fragile one ------------------------------------------------------------------------

def test_inventory_carries_certs_per_address_and_never_for_a_fragile_host(tmp_path):
    hosts = {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(PAST)), cport(22, "ssh")],
             "192.0.2.21": [cport(22, "ssh")],
             FRAGILE: [cport(443, "https", cert(PAST, key_bits=512, self_signed=True))]}
    run, data = run_all(tmp_path, hosts)
    inv = {d["id"]: d for d in json.loads((run / "inventory.json").read_text())}
    assert inv["192.0.2.10"]["certs"] == [{"ip": "192.0.2.10", "port": 3389, "cert": cert(PAST)}]
    assert "certs" not in inv["192.0.2.21"]                       # a device with no cert data reads as before
    assert "certs" not in inv[FRAGILE]
    assert all("cert" not in p for d in inv.values() for p in d["ports"])     # the ports rows are byte-as-before


def test_a_fragile_hosts_port_gives_no_cert_finding_note_or_count_even_when_a_versions_file_names_it(tmp_path):
    hosts = {FRAGILE: [cport(443, "https", cert(PAST, key_bits=512, self_signed=True)),
                       cport(3389, "ms-wbt-server", cert(SOON, key_type="dsa"))]}
    run, data = run_all(tmp_path, hosts, [hrow(FRAGILE, 443, htls("2025-01-01T00:00:00Z"))])
    assert mine(data) == [] and data["cert_notes"]["rows"] == [] and data["cert_notes"]["past_end"] == []
    assert data["cert_notes"]["tls"] == 0 and data["cert_notes"]["nocert"] == 0 and data["cert_notes"]["nokey"] == 0
    # and the pure function: a fragile-marked device with certs is skipped whole
    dev = {"id": FRAGILE, "ips": [FRAGILE], "names": {}, "fragile": True, "http": [],
           "certs": [{"ip": FRAGILE, "port": 443, "cert": cert(PAST, key_bits=512)}]}
    f, notes = certs.apply([], [dev], START)
    assert f == [] and notes["tls"] == 0


# ---- findings from non-web TLS ports ----------------------------------------------------------------------------------------

def test_an_expired_certificate_on_a_non_web_port_is_one_low_finding_with_the_generic_title(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(PAST))]})
    [f] = mine(data)
    assert f["rule"] == "tls-cert-expired" and f["severity"] == "low" and f["where"] == "192.0.2.10:3389"
    assert f["title"] == "A service showed a certificate past its end date" and "url" not in f
    assert "the certificate the scanner was shown by this service" in f["action"].lower()
    assert "web service" not in f["title"] + f["action"]
    assert data["cert_notes"]["past_end"] == [{"device": "192.0.2.10", "where": "192.0.2.10:3389"}]


def test_the_expired_title_is_generic_for_web_services_too(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(443, "https")]}, [hrow("192.0.2.10", 443, htls("2025-01-01T00:00:00Z"))])
    [f] = mine(data)
    assert f["title"] == "A service showed a certificate past its end date" and f["url"] == "https://192.0.2.10:443"


def test_expiring_and_self_signed_on_non_web_ports_are_annex_notes_never_findings(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(636, "ldapssl", cert(SOON)), cport(3389, "ms-wbt-server", cert(self_signed=True))]})
    assert mine(data) == []
    assert sorted(kinds(data)) == [("192.0.2.10:3389", "self-signed"), ("192.0.2.10:636", "expiring")]
    [soon] = [r for r in data["cert_notes"]["rows"] if r["where"] == "192.0.2.10:636"]
    assert soon["days"] == 5


def test_nmap_rows_never_say_name_mismatch(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(self_signed=True) | {"mismatched": True})]})
    assert all(k != "name mismatch" for _, k in kinds(data))


@pytest.mark.parametrize("ktype,bits,weak", [
    ("rsa", 1024, True), ("rsa", 2047, True), ("rsa", 2048, False), ("rsa", 4096, False),
    ("dsa", 1024, True), ("dsa", 2048, True), ("dsa", 3072, True), ("dsa", None, True),
    ("ec", 192, True), ("ec", 223, True), ("ec", 224, False), ("ec", 256, False),
    ("ed25519", 256, False), ("ed448", 456, False), ("ed25519", None, False), ("", 512, False), ("dh", 512, False),
    ("rsa", None, False), ("ec", None, False),
])
def test_weak_key_thresholds(tmp_path, ktype, bits, weak):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(key_type=ktype, key_bits=bits))]})
    got = mine(data, "tls-cert-weak-key")
    assert len(got) == (1 if weak else 0)
    if weak:
        [f] = got
        assert f["severity"] == "low" and f["where"] == "192.0.2.10:3389" and "url" not in f
        assert f["title"] == "A service showed a certificate with a weak key"
        assert "the scanner was shown" in f["action"].lower()


def test_the_weak_key_text_names_the_type_bits_and_for_dsa_the_reason(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(key_type="rsa", key_bits=1024)),
                                                  cport(636, "ldapssl", cert(key_type="dsa", key_bits=2048)),
                                                  cport(993, "imaps", cert(key_type="ec", key_bits=192))]})
    notes = {f["where"]: f["key_note"] for f in mine(data, "tls-cert-weak-key")}
    assert notes["192.0.2.10:3389"] == "RSA key of 1024 bits; 2048 bits is the current minimum"
    assert notes["192.0.2.10:636"] == "DSA key of 2048 bits; DSA is retired for TLS certificates at any length"
    assert notes["192.0.2.10:993"] == "elliptic-curve key of 192 bits; 224 bits is the current minimum"


def test_weak_key_is_never_known_exploited_and_joins_the_plan_as_one_item(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(key_bits=1024))],
                                   "192.0.2.21": [cport(3389, "ms-wbt-server", cert(key_bits=1024))]})
    got = mine(data, "tls-cert-weak-key")
    assert len(got) == 2 and all("kev" not in f["rule"] for f in got)
    plan = report_plan.build_plan(json.loads((run / "inventory.json").read_text()), data["findings"], [])
    item = next(i for i in plan.items if i.key == "f:tls-cert-weak-key")
    assert item.kev is False and len(item.devs) == 2
    assert report_plan.kev_fixes(plan.items) + report_plan.kev_held(plan.items) == 0
    assert plan.kev_pairs == 0                                              # NEXT 366: not in the per-CVE figure either


# ---- both sources on one port: httpx wins, never two expired findings ------------------------------------------------------

def _dev(order, http_after, nmap_after, nmap_bits=2048, nmap_self=False, http_self=False):
    http = [{"url": "https://192.0.2.10:443", "port": 443, "tls": {"not_after": http_after, "self_signed": http_self}}]
    cs = [{"ip": "192.0.2.10", "port": 443, "cert": cert(nmap_after, key_bits=nmap_bits, self_signed=nmap_self)}]
    base = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}}
    return [base | ({"http": http, "certs": cs} if order == 0 else {"certs": cs, "http": http})]


@pytest.mark.parametrize("order", [0, 1])
def test_both_expired_on_one_port_is_one_finding_in_either_order(order):
    f, notes = certs.apply([], _dev(order, "2025-01-01T00:00:00Z", PAST), START)
    assert [x["rule"] for x in f] == ["tls-cert-expired"] and f[0]["url"] == "https://192.0.2.10:443"
    assert notes["past_end_total"] == 1


@pytest.mark.parametrize("order", [0, 1])
def test_httpx_wins_the_dates_and_self_signed_on_an_https_port(order):
    f, notes = certs.apply([], _dev(order, "2030-01-01T00:00:00Z", PAST, nmap_self=True), START)
    assert f == [] and notes["rows"] == []
    f, notes = certs.apply([], _dev(order, "2025-01-01T00:00:00Z", LATER), START)
    assert [x["rule"] for x in f] == ["tls-cert-expired"]


@pytest.mark.parametrize("order", [0, 1])
def test_nmap_adds_the_key_size_on_an_https_port_httpx_read(order):
    f, notes = certs.apply([], _dev(order, "2030-01-01T00:00:00Z", LATER, nmap_bits=1024), START)
    assert [(x["rule"], x["where"]) for x in f] == [("tls-cert-weak-key", "192.0.2.10:443")]
    assert notes["nokey"] == 0


def test_an_https_row_without_tls_data_is_filled_from_nmap(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(443, "https", cert(PAST))]}, [hrow("192.0.2.10", 443)])
    [f] = mine(data)
    assert f["where"] == "192.0.2.10:443" and data["cert_notes"]["nocert"] == 0


def test_the_same_cert_on_two_addresses_of_one_device_counts_per_address(tmp_path):
    dev = {"id": "192.0.2.10", "ips": ["192.0.2.10", "192.0.2.11"], "names": {}, "http": [],
           "certs": [{"ip": "192.0.2.11", "port": 3389, "cert": cert(PAST)}, {"ip": "192.0.2.10", "port": 3389, "cert": cert(PAST)},
                     {"ip": "192.0.2.10", "port": 3389, "cert": cert(PAST)}]}
    f, _ = certs.apply([], [dev], START)
    assert sorted(x["where"] for x in f) == ["192.0.2.10:3389", "192.0.2.11:3389"]


# ---- time base: the run's start, never the report's build time --------------------------------------------------------------

def test_expired_and_expiring_are_measured_against_the_run_start_never_today(tmp_path):
    """SOON (25 Nov 2026) is before today's wall clock but 5 days after the run start: expiring, never expired; and a report
    built later from the same findings.json says the same."""
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(SOON))]})
    assert mine(data) == [] and kinds(data) == [("192.0.2.10:3389", "expiring")]
    again = certs.annex_block(data["cert_notes"])
    assert again == certs.annex_block(json.loads(json.dumps(data["cert_notes"])))
    assert "in 5 days from the scan start" in " ".join(t for r in again["rows"] for t in r["text"])
    f2, n2 = certs.apply([], [{"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}, "http": [],
                               "certs": [{"ip": "192.0.2.10", "port": 3389, "cert": cert(SOON)}]}], "2026-11-26T10:00:00+00:00")
    assert [x["rule"] for x in f2] == ["tls-cert-expired"]         # the verdict moves only with the run start


def test_no_run_start_means_no_date_verdict_for_nmap_rows(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(PAST))]}, started=None)
    assert mine(data, "tls-cert-expired") == [] and data["cert_notes"]["dates_unread"] == 1


# ---- not-checked lines ------------------------------------------------------------------------------------------------------

def test_new_not_checked_lines_count_tls_services_without_data(tmp_path):
    hosts = {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(key_type="", key_bits=None)), cport(8443, "ssl/http"),
                            cport(443, "https")]}
    run, data = run_all(tmp_path, hosts)
    n = data["cert_notes"]
    assert (n["tls"], n["nocert"], n["nokey"]) == (3, 2, 3)
    got = lines(data)
    assert "Certificates on 2 TLS services: not checked, the scan returned no certificate data for them." in got
    assert "Certificate key size on 3 TLS services: not checked, the scan returned no key size for them." in got
    assert certs.NOT_DONE_FRAGILE in got
    assert certs.NOT_DONE_KEY not in got and certs.NOT_DONE_NONWEB not in got


def test_the_fragile_line_is_standing_and_the_count_lines_only_when_non_zero(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert())]})
    got = lines(data)
    assert got == [certs.NOT_DONE_FRAGILE]
    assert certs.NOT_DONE_FRAGILE == "Certificates on fragile devices: not checked; fragile devices get no TLS probe."


def test_one_tls_service_reads_singular(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(443, "https")]})
    assert "Certificates on 1 TLS service: not checked, the scan returned no certificate data for it." in lines(data)


def test_an_older_findings_json_keeps_the_old_lines():
    b = certs.annex_block({"https": 2, "read": 0, "dates_unread": 0, "rows": []})
    assert certs.NOT_DONE_KEY in b["not_checked"] and certs.NOT_DONE_NONWEB in b["not_checked"]
    assert certs.NOT_DONE_FRAGILE not in b["not_checked"]


def test_dates_unread_line_says_tls_services_on_a_new_run():
    b = certs.annex_block({"https": 0, "read": 0, "dates_unread": 2, "rows": [], "tls": 2, "nocert": 0, "nokey": 0})
    assert "Certificate dates on 2 TLS services: not checked, a date could not be read or the scan's start time was not recorded." in b["not_checked"]


# ---- the HTML: bounded and inert --------------------------------------------------------------------------------------------

def _annex(tmp_path, notes):
    from test_report_context import SITE, build_ctx, make_site
    from scanengine.report import render_annex
    from scanengine.site import load_site
    make_site(tmp_path)
    site = load_site(SITE, root=tmp_path)
    over = {"findings.json": {"findings": [], "rule_errors": [], **({"cert_notes": notes} if notes is not None else {})}}
    return render_annex(build_ctx(tmp_path, site, over=over))


def _c(page):
    i = page.index('id="annex-c"')
    return page[i:page.index('id="annex-d"')]


def test_annex_c_renders_a_planted_subject_and_a_credentials_url_inert(tmp_path):
    evil_cn = "<script>alert(1)</script>"
    p = cport(3389, "ms-wbt-server", cert(self_signed=True))
    p["scripts"] = {"ssl-cert": f"Subject: commonName={evil_cn}\nIssuer: commonName={evil_cn}"}
    run, data = run_all(tmp_path, {"192.0.2.10": [p, cport(8443, "https")]},
                        [hrow("192.0.2.10", 8443, htls(self_signed=True)) | {"url": "https://user:pw@192.0.2.10:8443/x?<b>"}])
    c = _c(_annex(tmp_path / "a", data["cert_notes"]))
    assert "<script>" not in c and "pw@" not in c and "<b>" not in c
    assert "192.0.2.10:3389" in c and "192.0.2.10:8443" in c
    assert "Certificates the scan was shown" in c and "Certificates the web check was shown" not in c


def test_the_findings_page_prints_the_key_note_escaped(tmp_path):
    from test_report_context import SITE, build_ctx, make_site
    from scanengine.report import render_main
    from scanengine.site import load_site
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(3389, "ms-wbt-server", cert(key_bits=1024))]})
    make_site(tmp_path / "s")
    site = load_site(SITE, root=tmp_path / "s")
    page = render_main(build_ctx(tmp_path / "s", site, over={"findings.json": data}))
    assert "RSA key of 1024 bits; 2048 bits is the current minimum" in page
    assert "A service showed a certificate with a weak key" in page


def test_the_key_note_is_built_only_from_an_allow_listed_type_and_an_int():
    dev = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}, "http": [],
           "certs": [{"ip": "192.0.2.10", "port": 3389, "cert": cert(key_type="<script>", key_bits=512)},
                     {"ip": "192.0.2.10", "port": 3390, "cert": cert(key_type="rsa", key_bits="512")},
                     {"ip": "192.0.2.10", "port": 3391, "cert": cert(key_type="rsa", key_bits=True)},
                     {"ip": "192.0.2.10<x>", "port": 3392, "cert": cert(key_bits=512)},
                     {"ip": "192.0.2.10", "port": "3393<x>", "cert": cert(key_bits=512)},
                     {"ip": "192.0.2.10", "port": 3394, "cert": "junk"}, "junk"]}
    f, notes = certs.apply([], [dev], START)
    assert f == [] and "<" not in json.dumps(notes)


def test_a_key_size_counts_as_read_only_when_it_could_be_judged():
    def nokey(c):
        dev = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}, "http": [], "certs": [{"ip": "192.0.2.10", "port": 3389, "cert": c}]}
        return certs.apply([], [dev], START)[1]["nokey"]
    assert [nokey(cert(key_type=t, key_bits=b)) for t, b in (("rsa", 2048), ("ec", 256), ("dsa", None), ("ed25519", None),
                                                               ("ed448", None), ("rsa", None), ("ec", None), ("dh", 2048), ("", 2048))] \
        == [0, 0, 0, 0, 0, 1, 1, 1, 1]


# ---- r1 (product r0 083c4ed0: SHOULD-1, SHOULD-2, SHOULD-3, NIT heading) -----------------------------------------------------

def test_r1_should1_nmap_tunnel_ssl_is_kept_and_counted_as_a_tls_service(tmp_path):
    """Real nmap XML writes an SSL-wrapped web port as name="http" tunnel="ssl"; the parser keeps `tunnel` and the count
    sees it (it was dropped, so such a port was never counted as a TLS service without data)."""
    port = parse_one(tmp_path, '<port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>')
    assert port["tunnel"] == "ssl" and port["service"] == "http"
    (tmp_path / "b").mkdir()
    plain = parse_one(tmp_path / "b", '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>')
    assert "tunnel" not in plain
    (tmp_path / "c").mkdir()
    odd = parse_one(tmp_path / "c", '<port protocol="tcp" portid="81"><state state="open"/><service name="http" tunnel="x&lt;b&gt;"/></port>')
    assert "tunnel" not in odd
    p = vport(8443, "http", "", "", [])
    p["tunnel"] = "ssl"
    run, data = run_all(tmp_path / "r", {"192.0.2.10": [p, cport(80, "http")]})
    assert (data["cert_notes"]["tls"], data["cert_notes"]["nocert"]) == (1, 1)
    inv = json.loads((run / "inventory.json").read_text())
    assert inv[0]["tls_ports"] == [{"ip": "192.0.2.10", "port": 8443}]
    assert all("tunnel" not in q for q in inv[0]["ports"])                   # ports rows stay byte-as-before


def test_r1_should1_no_tls_ports_key_for_a_device_without_one_or_a_fragile_one(tmp_path):
    run, data = run_all(tmp_path, {"192.0.2.10": [cport(22, "ssh")], FRAGILE: [cport(443, "https")]})
    inv = {d["id"]: d for d in json.loads((run / "inventory.json").read_text())}
    assert "tls_ports" not in inv["192.0.2.10"] and "tls_ports" not in inv[FRAGILE]


def _two(http, certs_, tls_ports=()):
    return [{"id": "192.0.2.10", "ips": ["192.0.2.10", "192.0.2.11"], "names": {}, "http": http, "certs": certs_,
             "tls_ports": list(tls_ports)}]


def test_r1_should2_an_httpx_read_on_one_address_never_hides_an_expired_cert_on_another():
    http = [{"url": "https://192.0.2.10:443", "tls": {"not_after": "2030-01-01T00:00:00Z"}}]
    cs = [{"ip": "192.0.2.11", "port": 443, "cert": cert(PAST)}, {"ip": "192.0.2.10", "port": 443, "cert": cert(PAST)}]
    f, notes = certs.apply([], _two(http, cs), START)
    assert [(x["rule"], x["where"]) for x in f] == [("tls-cert-expired", "192.0.2.11:443")]


def test_r1_should2_counts_are_per_address_and_port():
    http = [{"url": "https://192.0.2.10:443", "tls": {"not_after": "2030-01-01T00:00:00Z"}}]
    cs = [{"ip": "192.0.2.10", "port": 443, "cert": cert()}]
    tp = [{"ip": "192.0.2.10", "port": 443}, {"ip": "192.0.2.11", "port": 443}]
    f, notes = certs.apply([], _two(http, cs, tp), START)
    assert (notes["tls"], notes["nocert"], notes["nokey"]) == (2, 1, 1)


def test_r1_should2_a_name_row_covers_its_port_on_every_address_of_the_device():
    """A row httpx read for a NAME cannot say which address answered: its dates win on that port for every address (never two
    expired findings for one port); nmap still adds the key size."""
    http = [{"url": "https://a.example.com:443", "name": "a.example.com", "tls": {"not_after": "2025-01-01T00:00:00Z"}}]
    cs = [{"ip": "192.0.2.10", "port": 443, "cert": cert(PAST, key_bits=1024)}, {"ip": "192.0.2.11", "port": 443, "cert": cert(PAST)}]
    f, notes = certs.apply([], _two(http, cs), START)
    assert sorted((x["rule"], x["where"]) for x in f) == [("tls-cert-expired", "a.example.com:443"),
                                                          ("tls-cert-weak-key", "192.0.2.10:443")]


@pytest.mark.parametrize("with_tls", [True, False])
@pytest.mark.parametrize("reverse", [False, True])
def test_r1_should3_httpx_present_or_absent_and_list_order(with_tls, reverse):
    http = [{"url": "https://192.0.2.10:443", **({"tls": {"not_after": "2030-01-01T00:00:00Z"}} if with_tls else {})},
            {"url": "https://192.0.2.10:8443", "tls": {"not_after": "2030-01-01T00:00:00Z"}}]
    cs = [{"ip": "192.0.2.10", "port": 443, "cert": cert(PAST)}, {"ip": "192.0.2.10", "port": 8443, "cert": cert(PAST)}]
    if reverse:
        http, cs = http[::-1], cs[::-1]
    f, notes = certs.apply([], _two(http, cs), START)
    want = [] if with_tls else [("tls-cert-expired", "192.0.2.10:443")]
    assert sorted((x["rule"], x["where"]) for x in f) == want
    assert "url" not in (f[0] if f else {})                    # nmap's verdict: no url


def test_r1_nit_an_older_findings_json_keeps_the_old_heading(tmp_path):
    c = _c(_annex(tmp_path, {"https": 1, "read": 0, "dates_unread": 0, "rows": []}))
    assert "Certificates the web check was shown" in c and "Certificates the scan was shown" not in c
    c = _c(_annex(tmp_path / "b", {"https": 1, "read": 0, "dates_unread": 0, "rows": [], "tls": 1, "nocert": 1, "nokey": 1}))
    assert "Certificates the scan was shown" in c


# ---- SPEC 353-S2 v2: testssl --server-defaults fills the cert gap; hostCert#1's rows feed certs.apply ----------------------

S2_SEQUENTIAL = Intensity(50, 10, 1)          # one testssl call per target, so each call's argv is seen on its own
S2_CHECKS = ["--protocols", "--vulnerable"]
S2_READ = "--server-defaults"


def tjson(ip, port, *certs_):
    """A testssl --jsonfile with one protocol row and, per host cert, its rows as testssl 3.2.5 writes them (" <hostCert#N>"
    after the id when there are several): keySize "RSA 2048 bits (exponent is 65537)" (testssl.sh:9466-9510 appends the
    exponent, the curve or a named DH prime), caIssuers "selfsigned" or the issuer CN, a chain_of_trust row (never read: it
    says "self signed" for a private root too), dates "%F %H:%M" (UTC)."""
    rows = [{"id": "TLS1_2", "ip": f"{ip}/{ip}", "port": str(port), "severity": "OK", "finding": "offered"}]
    for n, (nb, na, key, issuer) in enumerate(certs_, 1):
        sfx = f" <hostCert#{n}>" if len(certs_) > 1 else ""
        row = {"ip": f"{ip}/{ip}", "port": str(port), "severity": "INFO"}
        rows += [row | {"id": f"cert_keySize{sfx}", "finding": key},
                 row | {"id": f"cert_caIssuers{sfx}", "finding": issuer},
                 row | {"id": f"cert_chain_of_trust{sfx}", "finding": "failed (self signed CA in chain)."},
                 row | {"id": f"cert_notBefore{sfx}", "finding": nb},
                 row | {"id": f"cert_notAfter{sfx}", "finding": na}]
    return json.dumps(rows)


def _utc(value):
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


BAD = ("2024-01-01 00:00", "2025-01-01 00:00", "RSA 1024 bits (exponent is 65537)", "selfsigned")


def test_353s2_a_testssl_cert_on_a_port_without_an_nmap_cert_gives_findings_and_only_fills_gaps(tmp_path):
    """End to end: the tls stage (fake testssl answering every call, sequential path) then analyse. 192.0.2.10:8443 has no nmap
    cert: its call carries the cert read and testssl's hostCert#1 (RSA 1024, ended before the run START, issuer "selfsigned")
    lands in inventory's `certs` in parsers._cert's shape, giving one weak-key and one expired finding. 192.0.2.21:443 has a
    full nmap cert: today's argv, no testssl cert row kept (the fake answers with a bad one anyway). 192.0.2.30:9443 returns
    three host certs: only hostCert#1 feeds the port, the others are never read."""
    bodies = {"192.0.2.10:8443": tjson("192.0.2.10", 8443, BAD), "192.0.2.21:443": tjson("192.0.2.21", 443, BAD),
              "192.0.2.30:9443": tjson("192.0.2.30", 9443, ("2024-01-01 00:00", "2030-01-01 00:00", "EC 256 bits (curve P-256)", "Test CA"),
                                       ("2024-01-01 00:00", "2025-01-01 00:00", "RSA 512 bits (exponent is 3)", "selfsigned"),
                                       ("2024-01-01 00:00", "2025-01-01 00:00", "DSA 1024 bits", "selfsigned"))}
    calls = {}

    def handler(tool, args, log):
        assert tool == "testssl", tool
        calls[args[-1]] = list(args)
        out = Path(args[args.index("--jsonfile") + 1])
        (out if out.is_absolute() else run_dir[0] / out).write_text(bodies[args[-1]])
        return 0

    run_dir = []

    def stage(run, scope):
        run_dir.append(run)
        guard = FakeGuard(run, handler=handler)
        result = tls.run(make_ctx(run, guard, scope=scope, tools=tool_infos("testssl"), intensity=S2_SEQUENTIAL))
        assert result.state == "done" and result.counts["certread_targets"] == 2
        saved = json.loads((run / "tls.json").read_text())
        assert len(saved["certs"]) == 2                     # the two reads' certificates, never an issue row
        assert result.counts["issues"] == sum(len(v) for k, v in saved.items() if k != "certs")

    hosts = {"192.0.2.10": [cport(8443, "https")], "192.0.2.21": [cport(443, "https", cert())],
             "192.0.2.30": [cport(9443, "https")]}
    run, data = run_all(tmp_path, hosts, stage=stage)
    # the gap port's call reads the cert (the read after the checks, the target last); the full-cert port's call is today's
    gap = calls["192.0.2.10:8443"]
    assert gap[-1] == "192.0.2.10:8443" and gap[-2] == S2_READ and gap[-4:-2] == S2_CHECKS and gap.count(S2_READ) == 1
    assert "--nodns" not in gap                                   # the guard's (forced), never the stage's
    assert calls["192.0.2.21:443"] == tls._single_argv("tls/192.0.2.21_443", "192.0.2.21", 443, None, None)
    assert S2_READ not in calls["192.0.2.21:443"]
    assert tls._single_argv("tls/192.0.2.10_8443", "192.0.2.10", 8443, None, None, certread=True) == gap
    # testssl's cert lands in inventory `certs`, in parsers._cert's shape
    inv = {d["id"]: d for d in json.loads((run / "inventory.json").read_text())}
    [row] = [r for r in inv["192.0.2.10"].get("certs", []) if (r.get("ip"), r.get("port")) == ("192.0.2.10", 8443)]
    c = row["cert"]
    assert set(c) == {"not_before", "not_after", "key_type", "key_bits", "self_signed"}
    assert (c["key_type"], c["key_bits"], c["self_signed"]) == ("rsa", 1024, True)
    assert parsers._cert_date(c["not_after"]) == c["not_after"] and parsers._cert_date(c["not_before"]) == c["not_before"]
    assert _utc(c["not_after"]) == datetime(2025, 1, 1, tzinfo=UTC)
    assert _utc(c["not_before"]) == datetime(2024, 1, 1, tzinfo=UTC)
    # certs.apply: weak key and expired (against the injected run START) for the gap port; nothing for nmap's good cert
    assert sorted((f["rule"], f["where"]) for f in mine(data) if f["where"].startswith("192.0.2.10")) == [
        ("tls-cert-expired", "192.0.2.10:8443"), ("tls-cert-weak-key", "192.0.2.10:8443")]
    assert ("192.0.2.10:8443", "self-signed") in kinds(data)
    assert [f for f in mine(data) if f["where"].startswith("192.0.2.21")] == []
    assert [r["cert"] for r in inv["192.0.2.21"]["certs"]] == [cert()]          # no testssl row on a port nmap read whole
    # several host certs: hostCert#1 only (EC 256, good dates, issuer named): one row, no finding from #2 or #3
    [many] = [r["cert"] for r in inv["192.0.2.30"].get("certs", []) if r.get("port") == 9443]
    assert (many["key_type"], many["key_bits"], many["self_signed"]) == ("ec", 256, False)
    assert [f for f in mine(data) if f["where"].startswith("192.0.2.30")] == []


def _tfile(tmp_path, rows):
    p = tmp_path / "t.json"
    p.write_text(rows if isinstance(rows, str) else json.dumps(rows))
    return p


def _row(rid, finding, **kw):
    return {"id": rid, "ip": "192.0.2.10/192.0.2.10", "port": "443", "severity": "INFO", "finding": finding, **kw}


GOOD_ROWS = [_row("cert_notBefore", "2024-01-01 00:00"), _row("cert_notAfter", "2030-06-30 23:59"),
             _row("cert_keySize", "RSA 2048 bits (exponent is 65537)"), _row("cert_caIssuers", "Test CA")]
GOOD_CERT = {"not_before": "2024-01-01T00:00:00Z", "not_after": "2030-06-30T23:59:00Z", "key_type": "rsa", "key_bits": 2048,
             "self_signed": False}


def _with(rid, finding, **kw):
    return [r for r in GOOD_ROWS if r["id"] != rid] + ([_row(rid, finding, **kw)] if finding is not None else [])


# (case, rows, expected cert dict changes from GOOD_CERT) -- one table, every shape the parser meets (BUILDER-PITFALLS 11)
PARSE_TABLE = [
    ("all read", GOOD_ROWS, {}),
    # dates: exactly "YYYY-MM-DD HH:MM" (testssl's "%F %H:%M", UTC) -> "YYYY-MM-DDTHH:MM:00Z"; any other shape is None
    ("date iso already", _with("cert_notAfter", "2030-06-30T23:59:00"), {"not_after": None}),
    ("date with seconds", _with("cert_notAfter", "2030-06-30 23:59:00"), {"not_after": None}),
    ("date with zone", _with("cert_notAfter", "2030-06-30 23:59 UTC"), {"not_after": None}),
    ("date leading space", _with("cert_notAfter", " 2030-06-30 23:59"), {"not_after": None}),
    ("date impossible", _with("cert_notAfter", "2025-13-45 99:99"), {"not_after": None}),
    ("date words", _with("cert_notBefore", "Jan  1 00:00:00 2024 GMT"), {"not_before": None}),
    ("date empty", _with("cert_notAfter", ""), {"not_after": None}),
    ("date huge", _with("cert_notAfter", "x" * 600), {"not_after": None}),
    ("date missing", _with("cert_notAfter", None), {"not_after": None}),
    ("date not a string", _with("cert_notAfter", 20300630), {"not_after": None}),
    ("date non-ASCII digits", _with("cert_notAfter", "\u0662\u0660\u0662\u0667-01-01 00:00"), {"not_after": None}),
    ("date one non-ASCII digit", _with("cert_notAfter", "2027-01-0\u0661 00:00"), {"not_after": None}),
    # key: the closed map; bits only through parsers' bound (<= 65536), else None
    ("key ec", _with("cert_keySize", "EC 256 bits"), {"key_type": "ec", "key_bits": 256}),
    # SFH 1: the suffix testssl 3.2.5 appends (testssl.sh:9466-9510), one closed form per key type, after " (Odd)"
    ("key rsa without the exponent", _with("cert_keySize", "RSA 2048 bits"), {}),
    ("key rsa 1024 with exponent", _with("cert_keySize", "RSA 1024 bits (exponent is 65537)"), {"key_bits": 1024}),
    ("key rsa exponent 3", _with("cert_keySize", "RSA 2048 bits (exponent is 3)"), {}),
    ("key rsa exponent 1", _with("cert_keySize", "RSA 2048 bits (exponent is 1)"), {}),
    ("key rsa odd with exponent", _with("cert_keySize", "RSA 8192 bits (Odd) (exponent is 65537)"), {"key_bits": 8192}),
    ("key ec nist curve", _with("cert_keySize", "EC 256 bits (curve P-256)"), {"key_type": "ec", "key_bits": 256}),
    ("key ec oid curve", _with("cert_keySize", "EC 384 bits (curve secp384r1)"), {"key_type": "ec", "key_bits": 384}),
    ("key ec brainpool curve", _with("cert_keySize", "EC 256 bits (curve brainpoolP256r1)"),
     {"key_type": "ec", "key_bits": 256}),
    ("key ec 160 curve", _with("cert_keySize", "EC 160 bits (curve secp160r1)"), {"key_type": "ec", "key_bits": 160}),
    ("key dh named prime", _with("cert_keySize", "DH 2048 bits (RFC7919/ffdhe2048)"), {"key_type": "dh", "key_bits": 2048}),
    ("key dh long prime name", _with("cert_keySize",
                                     "DH 1024 bits (sun.security.provider/1024-bit DSA group with 160-bit prime order subgroup)"),
     {"key_type": "dh", "key_bits": 1024}),
    ("key dh odd with prime", _with("cert_keySize", "DH 8192 bits (Odd) (RFC7919/ffdhe8192)"),
     {"key_type": "dh", "key_bits": 8192}),
    ("key dsa odd", _with("cert_keySize", "DSA 8192 bits (Odd)"), {"key_type": "dsa", "key_bits": 8192}),
    # ... and nothing else: an unknown or misplaced suffix leaves the key not checked
    ("key unknown suffix", _with("cert_keySize", "RSA 2048 bits (something else)"), {"key_type": "", "key_bits": None}),
    ("key rsa with a curve", _with("cert_keySize", "RSA 2048 bits (curve P-256)"), {"key_type": "", "key_bits": None}),
    ("key ec with an exponent", _with("cert_keySize", "EC 256 bits (exponent is 65537)"), {"key_type": "", "key_bits": None}),
    ("key ec with a prime name", _with("cert_keySize", "EC 256 bits (RFC7919/ffdhe2048)"), {"key_type": "", "key_bits": None}),
    ("key rsa with a prime name", _with("cert_keySize", "RSA 2048 bits (RFC7919/ffdhe2048)"),
     {"key_type": "", "key_bits": None}),
    ("key dsa with a suffix", _with("cert_keySize", "DSA 1024 bits (exponent is 65537)"), {"key_type": "", "key_bits": None}),
    ("key dh with a curve", _with("cert_keySize", "DH 2048 bits (curve P-256)"), {"key_type": "", "key_bits": None}),
    ("key ec odd", _with("cert_keySize", "EC 256 bits (Odd)"), {"key_type": "", "key_bits": None}),
    ("key odd after the exponent", _with("cert_keySize", "RSA 8192 bits (exponent is 65537) (Odd)"),
     {"key_type": "", "key_bits": None}),
    ("key two exponents", _with("cert_keySize", "RSA 2048 bits (exponent is 65537) (exponent is 3)"),
     {"key_type": "", "key_bits": None}),
    ("key exponent in hex", _with("cert_keySize", "RSA 2048 bits (exponent is 01:00:01)"), {"key_type": "", "key_bits": None}),
    ("key exponent non-ASCII", _with("cert_keySize", "RSA 2048 bits (exponent is \u0663)"), {"key_type": "", "key_bits": None}),
    ("key exponent too long", _with("cert_keySize", "RSA 2048 bits (exponent is " + "9" * 21 + ")"),
     {"key_type": "", "key_bits": None}),
    ("key curve with a space", _with("cert_keySize", "EC 256 bits (curve P 256)"), {"key_type": "", "key_bits": None}),
    ("key curve with markup", _with("cert_keySize", "EC 256 bits (curve <b>)"), {"key_type": "", "key_bits": None}),
    ("key curve too long", _with("cert_keySize", "EC 256 bits (curve " + "a" * 41 + ")"), {"key_type": "", "key_bits": None}),
    ("key dh prime with markup", _with("cert_keySize", "DH 2048 bits (<b>)"), {"key_type": "", "key_bits": None}),
    ("key dh empty name", _with("cert_keySize", "DH 2048 bits ()"), {"key_type": "", "key_bits": None}),
    ("key dh name not in testssl's list", _with("cert_keySize", "DH 2048 bits (RFC7919/ffdhe1024)"),
     {"key_type": "", "key_bits": None}),
    ("key dh name case differs", _with("cert_keySize", "DH 2048 bits (rfc7919/ffdhe2048)"), {"key_type": "", "key_bits": None}),
    ("key suffix without its space", _with("cert_keySize", "RSA 2048 bits(exponent is 65537)"),
     {"key_type": "", "key_bits": None}),
    ("key suffix trailing space", _with("cert_keySize", "RSA 2048 bits (exponent is 65537) "),
     {"key_type": "", "key_bits": None}),
    ("key suffix newline", _with("cert_keySize", "RSA 2048 bits (exponent is 65537)\n"), {"key_type": "", "key_bits": None}),
    ("key bits non-ASCII digit", _with("cert_keySize", "RSA 2\u0660\u0664\u0668 bits"), {"key_type": "rsa", "key_bits": None}),
    ("key dsa", _with("cert_keySize", "DSA 1024 bits"), {"key_type": "dsa", "key_bits": 1024}),
    ("key dh", _with("cert_keySize", "DH 2048 bits"), {"key_type": "dh", "key_bits": 2048}),
    ("key rsa odd", _with("cert_keySize", "RSA 8192 bits (Odd)"), {"key_type": "rsa", "key_bits": 8192}),
    ("key ed25519 spec form", _with("cert_keySize", "EdDSA ED25519"), {"key_type": "ed25519", "key_bits": None}),
    ("key ed448 spec form", _with("cert_keySize", "EdDSA ED448"), {"key_type": "ed448", "key_bits": None}),
    ("key ed25519 as testssl writes it", _with("cert_keySize", "EdDSA Ed25519"), {"key_type": "ed25519", "key_bits": None}),
    ("key ed448 as testssl writes it", _with("cert_keySize", "EdDSA Ed448"), {"key_type": "ed448", "key_bits": None}),
    ("key gost", _with("cert_keySize", "GOST 256 bits"), {"key_type": "", "key_bits": None}),
    ("key ml-dsa", _with("cert_keySize", "ML-DSA ML-DSA-44"), {"key_type": "", "key_bits": None}),
    ("key ec unexpected", _with("cert_keySize", " EC 600 bits (not expected)"), {"key_type": "", "key_bits": None}),
    ("key lower case", _with("cert_keySize", "rsa 2048 bits"), {"key_type": "", "key_bits": None}),
    ("key markup", _with("cert_keySize", "<b> 2048 bits"), {"key_type": "", "key_bits": None}),
    ("key bits too big", _with("cert_keySize", "RSA 99999999 bits"), {"key_type": "rsa", "key_bits": None}),
    ("key bits over bound", _with("cert_keySize", "RSA 70000 bits"), {"key_type": "rsa", "key_bits": None}),
    ("key bits negative", _with("cert_keySize", "RSA -5 bits"), {"key_type": "rsa", "key_bits": None}),
    ("key bits zero", _with("cert_keySize", "RSA 0 bits"), {"key_type": "rsa", "key_bits": None}),
    ("key cannot be determined", _with("cert_keySize", "", severity="cannot be determined"),
     {"key_type": "", "key_bits": None}),
    ("key missing", _with("cert_keySize", None), {"key_type": "", "key_bits": None}),
    # self-signed: cert_caIssuers == "selfsigned" only; chain_of_trust is never read ("self signed CA in chain" = private CA)
    ("selfsigned", _with("cert_caIssuers", "selfsigned"), {"self_signed": True}),
    ("issuer case differs", _with("cert_caIssuers", "SelfSigned"), {"self_signed": False}),
    ("private CA in chain", GOOD_ROWS + [_row("cert_chain_of_trust", "failed (self signed CA in chain).")],
     {"self_signed": False}),
    ("chain says self signed, no issuer row", _with("cert_caIssuers", None) + [_row("cert_chain_of_trust",
                                                                                   "failed (self signed).")],
     {"self_signed": False}),
    # hostCert#1 only: the bare id or " <hostCert#1>"; #2 and later never read
    ("hostCert#1 suffix", [r | {"id": r["id"] + " <hostCert#1>"} for r in GOOD_ROWS]
     + [r | {"id": r["id"] + " <hostCert#2>", "finding": "RSA 512 bits" if "key" in r["id"] else r["finding"]}
        for r in GOOD_ROWS], {}),
    ("hostCert#2 only", [r | {"id": r["id"] + " <hostCert#2>"} for r in GOOD_ROWS], None),
    ("hostCert#10 is not #1", [r | {"id": r["id"] + " <hostCert#10>"} for r in GOOD_ROWS], None),
    ("odd suffix", [r | {"id": r["id"] + " <hostCert#1>x"} for r in GOOD_ROWS], None),
    # a field given twice with two values cannot be told apart: that field is unread (fail closed)
    ("key twice", GOOD_ROWS + [_row("cert_keySize", "RSA 512 bits")], {"key_type": "", "key_bits": None}),
    ("date twice", GOOD_ROWS + [_row("cert_notAfter", "2020-01-01 00:00")], {"not_after": None}),
    ("issuer twice", _with("cert_caIssuers", "selfsigned") + [_row("cert_caIssuers", "Test CA")], {"self_signed": False}),
    # no cert row at all, or a file that is not testssl's list: no cert
    ("no cert rows", [_row("TLS1_2", "offered")], None),
    ("other cert rows only", [_row("cert_chain_of_trust", "passed."), _row("cert_expirationStatus", "ok")], None),
    ("not a list", {"cert_keySize": "RSA 512 bits"}, None),
    ("torn", '[{"id": "cert_keySize", "finding": "RSA 512', None),
    ("rows not dicts", ["cert_keySize", 5, None], None),
    ("id not a string", [_row("cert_keySize", "RSA 512 bits") | {"id": 7}], None),
]


@pytest.mark.parametrize("case,rows,want", PARSE_TABLE, ids=[c[0] for c in PARSE_TABLE])
def test_353s2_parse_testssl_cert_reads_hostcert_1_into_the_nmap_cert_shape(tmp_path, case, rows, want):
    got = parsers.parse_testssl_cert(_tfile(tmp_path, rows))
    assert got == (None if want is None else GOOD_CERT | want), case
    if got is not None:
        assert got["not_after"] is None or parsers._cert_date(got["not_after"]) == got["not_after"]
        assert got["key_type"] in parsers.CERT_KEY_TYPES | {""} and type(got["self_signed"]) is bool


def test_353s2_parse_testssl_cert_missing_file_is_no_cert_and_cert_rows_stay_out_of_issue_rows(tmp_path):
    assert parsers.parse_testssl_cert(tmp_path / "absent.json") is None
    rows = [_row("cert_keySize", "RSA 512 bits", severity="HIGH"), _row("cert_caIssuers", "selfsigned", severity="CRITICAL"),
            _row("cert_notAfter", "2020-01-01 00:00", severity="CRITICAL")]
    assert parsers.parse_testssl(_tfile(tmp_path, rows)) == []           # never a tls_issues row (rules.py matches those)


# (case, rows in list order (nmap first, testssl after), expected merged cert) -- certs._cert_rows, the ONE merge site (R2-2)
N_DATES = {"not_before": "2024-01-01T00:00:00", "not_after": LATER}
MERGE_TABLE = [
    ("nmap dates, no key; testssl key fills it",
     [cert(key_bits=None), cert(key_bits=1024, self_signed=True, not_after=PAST)],
     cert(key_bits=1024)),                                       # nmap's dates and its bool self_signed stand (R2-3)
    ("nmap key read; testssl never replaces it",
     [cert(key_bits=2048), cert(key_bits=1024)], cert(key_bits=2048)),
    ("nmap no dates; testssl fills them",
     [cert(not_after=None, not_before=None), cert(not_after=PAST, not_before="2020-01-01T00:00:00Z")],
     cert(not_after=PAST, not_before="2020-01-01T00:00:00Z")),
    ("nmap unknown key type; testssl's key, type and bits together",
     [cert(key_type="", key_bits=None), cert(key_type="ec", key_bits=160)], cert(key_type="ec", key_bits=160)),
    ("nmap rsa without bits; testssl ec: the key is one field (type and bits from one row)",
     [cert(key_type="rsa", key_bits=None), cert(key_type="ec", key_bits=160)], cert(key_type="ec", key_bits=160)),
    ("testssl only: its row whole", [cert(key_bits=1024, self_signed=True)], cert(key_bits=1024, self_signed=True)),
    ("nmap self_signed False is read: testssl True does not replace it",
     [cert(self_signed=False), cert(self_signed=True)], cert(self_signed=False)),
    # PTA 3: the key is replaced only when certs cannot judge the held one (_key_read None), never because bits is None
    ("nmap ed25519 without bits is read: testssl rsa 1024 never replaces it",
     [cert(key_type="ed25519", key_bits=None), cert(key_bits=1024)], cert(key_type="ed25519", key_bits=None)),
    ("nmap dsa without bits is read: testssl rsa 1024 never replaces it",
     [cert(key_type="dsa", key_bits=None), cert(key_bits=1024)], cert(key_type="dsa", key_bits=None)),
    # SFH 6: a date fills exactly where certs cannot read the held one (_epoch None): the gap test's own notion (R2-4)
    ("nmap end date impossible (Feb 31); testssl's readable one fills it",
     [cert(not_after="2025-02-31T00:00:00Z"), cert(not_after=PAST)], cert(not_after=PAST)),
    ("nmap start date impossible; testssl's readable one fills it",
     [cert(not_before="2024-02-30T00:00:00Z"), cert(not_before="2020-01-01T00:00:00Z")],
     cert(not_before="2020-01-01T00:00:00Z")),
    ("nmap end date empty; testssl fills it", [cert(not_after=""), cert(not_after=PAST)], cert(not_after=PAST)),
    ("nmap end date not a string; testssl fills it", [cert(not_after=20250101), cert(not_after=PAST)], cert(not_after=PAST)),
    ("neither end date readable: the held one stays", [cert(not_after="2025-02-31T00:00:00Z"), cert(not_after="x")],
     cert(not_after="2025-02-31T00:00:00Z")),
    ("held end date readable: an unreadable later one never replaces it", [cert(), cert(not_after="x")], cert()),
]


@pytest.mark.parametrize("case,rows,want", MERGE_TABLE, ids=[c[0] for c in MERGE_TABLE])
def test_353s2_cert_rows_merge_per_port_field_by_field_in_list_order(case, rows, want):
    d = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "certs": [{"ip": "192.0.2.10", "port": 8443, "cert": c} for c in rows]
         + [{"ip": "192.0.2.10", "port": 9443, "cert": cert()}]}
    before = json.dumps(d, sort_keys=True)
    assert certs._cert_rows(d) == {("192.0.2.10", 8443): want, ("192.0.2.10", 9443): cert()}, case
    assert json.dumps(d, sort_keys=True) == before                      # the device's rows are never changed in place


@pytest.mark.parametrize("key_type", [["rsa"], {"t": "rsa"}, 5, None, True, ("rsa",)])
def test_353s2_a_key_type_that_is_not_a_string_is_not_checked_and_never_crashes(key_type):
    """SFH 5: a hand-edited or corrupt cert whose key_type is a list or dict (unhashable) reads as "key not checked" in
    _key_read, cert_read (the tls stage's gap test) and certs.apply, never as a TypeError that fails the stage."""
    c = cert(key_type=key_type)
    assert certs._key_read(c) is None and certs.cert_read(c) is False
    dev = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "certs": [{"ip": "192.0.2.10", "port": 8443, "cert": c}]}
    out, notes = certs.apply([], [dev], START)
    assert out == [] and notes["nokey"] == 1


def test_353s2_nmap_dates_without_a_key_size_plus_testssl_rsa_1024_gives_a_weak_key_finding():
    """R2-2: the nokey half of the gap fills. nmap read the dates (good) and no key size; the testssl row after it says
    RSA 1024: one weak-key finding for the port, no expired finding (nmap's dates stand), no self-signed note (nmap's
    bool counts as read, R2-3)."""
    dev = {"id": "192.0.2.10", "ips": ["192.0.2.10"],
           "certs": [{"ip": "192.0.2.10", "port": 8443, "cert": cert(key_bits=None)},
                     {"ip": "192.0.2.10", "port": 8443, "cert": cert(key_bits=1024, not_after=PAST, self_signed=True)}]}
    out, notes = certs.apply([], [dev], START)
    assert [(f["rule"], f["where"]) for f in out] == [("tls-cert-weak-key", "192.0.2.10:8443")]
    assert "1024" in out[0]["key_note"] and notes["rows"] == [] and (notes["nocert"], notes["nokey"]) == (0, 0)
    out, notes = certs.apply([], [dev | {"certs": dev["certs"][:1]}], START)    # nmap's row alone: key not checked
    assert out == [] and notes["nokey"] == 1


def _plant_tls(run, data):
    (run / "tls.json").write_text(json.dumps(data))


def _inv(run, scope):
    return {d["id"]: d for d in inventory.build(run, {}, scope)}


def test_353s2_inventory_appends_tls_json_certs_after_nmap_rows_and_drops_what_it_cannot_read(tmp_path):
    """tls.json's top-level "certs" list (the tls stage's cert reads) joins each device's certs AFTER the nmap rows, only
    for its own address, never a fragile one, and only a row it can read whole: a dict with this address, a real port and a
    cert object, re-checked field by field (bounded dates, the closed key-type set, an int key size, a bool) -- anything
    else is dropped, never printed and never a crash."""
    hosts = {"192.0.2.10": [cport(8443, "https", cert(key_bits=None))], "192.0.2.11": [cport(443, "https")],
             FRAGILE: [cport(443, "https")]}
    run = plant_run(tmp_path / "run", hosts)
    good = {"not_before": "2024-01-01T00:00:00Z", "not_after": "2025-01-01T00:00:00Z", "key_type": "rsa", "key_bits": 1024,
            "self_signed": True}
    _plant_tls(run, {"192.0.2.10": [], "certs": [
        {"ip": "192.0.2.10", "port": 8443, "cert": good},
        {"ip": "192.0.2.11", "port": 443, "cert": good | {"key_type": "<b>", "key_bits": 99999999,
                                                          "not_after": "<script>", "self_signed": "yes"}},
        {"ip": FRAGILE, "port": 443, "cert": good},                                   # fragile: never
        {"ip": "192.0.2.11", "port": "443", "cert": good},                            # port not an int
        {"ip": "192.0.2.11", "port": 0, "cert": good},
        {"ip": "192.0.2.11", "port": 70000, "cert": good},
        {"ip": "192.0.2.11", "port": True, "cert": good},
        {"ip": "192.0.2.99", "port": 443, "cert": good},                              # no such device
        {"ip": "192.0.2.11", "port": 443, "cert": "x"},
        {"ip": "192.0.2.11", "port": 443, "cert": good | {"subject": "a.example.com"}},     # an unknown key: not whole
        {"ip": "192.0.2.11", "port": 443, "cert": {k: v for k, v in good.items() if k != "self_signed"}},  # a key missing
        {"ip": "192.0.2.11", "port": 443},
        "not a row", None, 5]})
    scope = make_scope(["192.0.2.0/24"], fragile=[FRAGILE])
    inv = _inv(run, scope)
    assert inv["192.0.2.10"]["certs"] == [{"ip": "192.0.2.10", "port": 8443, "cert": cert(key_bits=None)},
                                          {"ip": "192.0.2.10", "port": 8443, "cert": good}]
    assert inv["192.0.2.11"]["certs"] == [{"ip": "192.0.2.11", "port": 443, "cert": {
        "not_before": "2024-01-01T00:00:00Z", "not_after": None, "key_type": "", "key_bits": None, "self_signed": False}}]
    assert "certs" not in inv[FRAGILE] and inv[FRAGILE]["tls_issues"] == []
    assert inv["192.0.2.10"]["tls_issues"] == [] and inv["192.0.2.11"]["tls_issues"] == []     # "certs" is not an address


def test_353s2_an_https_port_with_httpx_dates_and_a_testssl_read_keeps_httpx_dates_and_adds_the_key(tmp_path):
    """PTA 5, where the two sources meet: an httpx-only https port (httpx has good dates, no key size; nmap read no cert)
    is a gap, so the tls stage reads it; testssl says RSA 1024 with an end date already past. httpx wins the dates and
    flags on an https port (certs.apply), testssl adds only the key: one weak-key finding, no expired finding."""
    def handler(tool, args, log):
        out = Path(args[args.index("--jsonfile") + 1])
        (out if out.is_absolute() else run_dir[0] / out).write_text(tjson("192.0.2.10", 443, BAD))
        return 0

    run_dir = []

    def stage(run, scope):
        run_dir.append(run)
        guard = FakeGuard(run, handler=handler)
        result = tls.run(make_ctx(run, guard, scope=scope, tools=tool_infos("testssl"), intensity=S2_SEQUENTIAL))
        assert result.state == "done" and result.counts["certread_targets"] == 1
        assert S2_READ in guard.calls[0][1]

    _run, data = run_all(tmp_path, {"192.0.2.10": [cport(443, "https")]}, [hrow("192.0.2.10", 443, htls())], stage=stage)
    assert [f["rule"] for f in mine(data)] == ["tls-cert-weak-key"]
    assert "1024" in mine(data)[0]["key_note"]


def test_353s2_nmap_cert_dates_are_ascii_digits_only():
    """SR 5: _cert_date's pattern is ASCII digits only; a non-ASCII digit is never stored as a date."""
    assert parsers._cert_date("2027-01-01T00:00:00Z") == "2027-01-01T00:00:00Z"
    assert parsers._cert_date("\u0662\u0660\u0662\u0667-01-01T00:00:00Z") is None
    assert parsers._cert_date("2027-01-01T00:00:0\u0660Z") is None
    assert parsers._bits("2\u0660\u0664\u0668") is None and parsers._bits("2048") == 2048


@pytest.mark.parametrize("certs_value", ["x", 5, None, {"192.0.2.10": []}, True])
def test_353s2_a_tls_json_certs_value_that_is_not_a_list_adds_no_cert(tmp_path, certs_value):
    run = plant_run(tmp_path / "run", {"192.0.2.10": [cport(8443, "https")]})
    _plant_tls(run, {"192.0.2.10": [], "certs": certs_value})
    assert "certs" not in _inv(run, make_scope(["192.0.2.0/24"]))["192.0.2.10"]


def test_353s2_an_older_tls_json_without_certs_builds_the_inventory_as_before(tmp_path):
    """R2-5: a tls.json an older run wrote (keyed by address only, no "certs") builds exactly what it built before."""
    issue = {"port": 443, "id": "TLS1", "kind": "protocol", "severity": "LOW", "finding": "offered", "cve": ""}
    hosts = {"192.0.2.10": [cport(443, "https", cert())], "192.0.2.11": [cport(443, "https")]}
    run = plant_run(tmp_path / "run", hosts)
    _plant_tls(run, {"192.0.2.10": [issue]})
    inv = _inv(run, make_scope(["192.0.2.0/24"]))
    assert inv["192.0.2.10"]["tls_issues"] == [issue]
    assert inv["192.0.2.10"]["certs"] == [{"ip": "192.0.2.10", "port": 443, "cert": cert()}]
    assert "certs" not in inv["192.0.2.11"]
