"""NEXT 343 T4 (FRAGILE-TIERS-1N, spec v6 §1.3 rule 5, §1.4, I7): the built-in tables of scanengine/lightjudge.py and
`judge`, which turns the guard's light reads for one device into tiers.Reads.

- OT_MEDICAL_TEXT, PROMOTION_PATTERNS and OLD_SOFTWARE: every row has an id, a hit and a near-miss here (a row added
  without both fails the coverage tests). The pen's rule: bare "ABB", "Siemens" and "Philips" never count alone; a vendor
  name alone never promotes (pen Q2).
- judge: OT/medical text and old software count from any answer with readable text, whatever its error; promotion only
  from answers whose error is None (a truncated http answer too) (343-T4 Q1). An entry it cannot read counts for nothing
  and blocks promotion; input it cannot read at all (not a dict, or an internal error) is lightjudge.UNREADABLE, which
  tiers.after_reads turns into leave_alone (343-T4 Q2). Two tiers named means no promotion; the run date is passed in;
  never raises.
- I7 through judge then tiers.after_reads, with the real built-in ruleset's decisions: OT text blocks promotion, old
  software beats a promotion pattern, and only a rule-4 decision is promoted.
Addresses 192.0.2.x / 198.51.100.x and names example.com only."""
from datetime import date, datetime, timezone
from pathlib import Path
from types import MappingProxyType

import pytest

from scanengine import lightjudge, tiers
from scanengine.lightjudge import (OLD_SOFTWARE, OT_MEDICAL_TEXT, PROMOTION_PATTERNS, is_old, judge, ot_medical_ids,
                                   promotion_ids)
from scanengine.lightwire import LightAnswer
from scanengine.rules import fragile_hit, load
from scanengine.tiers import EMBEDDED, INFRASTRUCTURE, LEAVE_ALONE, TRULY_FRAGILE, Decision, Reads

REPO = Path(__file__).resolve().parents[1]
RS = load(REPO / "config" / "rules.yml")
IP, IP2 = "192.0.2.10", "198.51.100.20"
RUN = date(2026, 12, 2)


# --- answers as the wire gives them ----------------------------------------------------------------------------------

def http(title=None, server=None, *, port=80, error=None, truncated=False, ip=IP) -> dict:
    return {(ip, port, "http"): LightAnswer(kind="http", error=error, answered=True, scheme="http", status=200,
                                            server=server, title=title, truncated=truncated)}


def ssh(banner: bytes, *, port=22, error=None, ip=IP) -> dict:
    return {(ip, port, "ssh"): LightAnswer(kind="ssh", error=error, answered=True, banner=banner)}


def tls(der, *, port=443, error=None, ip=IP) -> dict:
    return {(ip, port, "tls"): LightAnswer(kind="tls", error=error, answered=True, protocol="TLSv1.2",
                                           cipher=("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128), cert_der=der)}


# a minimal DER certificate builder (the parser tests check the walker itself)
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _seq(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _name(cn: str, o: str = "") -> bytes:
    rdn = [(bytes.fromhex("550403"), cn)] + ([(bytes.fromhex("55040a"), o)] if o else [])
    return _seq(*(_tlv(0x31, _seq(_tlv(0x06, a), _tlv(0x0C, v.encode()))) for a, v in rdn))


def make_cert(subject_cn="host.example.com", subject_o="", issuer_cn="ca.example.com", issuer_o="") -> bytes:
    alg = _seq(_tlv(0x06, bytes.fromhex("2a864886f70d01010b")), b"\x05\x00")
    key = _seq(_tlv(0x02, b"\x00" + b"\xc1" * 256), _tlv(0x02, b"\x01\x00\x01"))
    spki = _seq(_seq(_tlv(0x06, bytes.fromhex("2a864886f70d010101")), b"\x05\x00"), _tlv(0x03, b"\x00" + key))
    body = _seq(_tlv(0xA0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x01"), alg, _name(issuer_cn, issuer_o),
                _seq(_tlv(0x17, b"240101000000Z"), _tlv(0x17, b"280101000000Z")), _name(subject_cn, subject_o), spki)
    return _seq(body, alg, _tlv(0x03, b"\x00" + b"\x5a" * 32))


def test_the_builder_makes_a_certificate_the_parser_reads():
    facts = lightjudge.cert_facts(make_cert("a.example.com", "Org"))
    assert facts is not None and facts.subject == "CN=a.example.com, O=Org"


# --- the tables: shape -------------------------------------------------------------------------------------------------

def test_every_row_has_a_unique_id_and_the_tables_are_tuples():
    ids = [r.id for r in OT_MEDICAL_TEXT] + [r.id for r in PROMOTION_PATTERNS] + [r.id for r in OLD_SOFTWARE]
    assert len(ids) == len(set(ids))
    assert all(isinstance(i, str) and i.strip() == i and i for i in ids)
    for table in (OT_MEDICAL_TEXT, PROMOTION_PATTERNS, OLD_SOFTWARE):
        assert isinstance(table, tuple) and table


def test_promotion_patterns_name_a_known_field_and_a_promotion_tier():
    for row in PROMOTION_PATTERNS:
        assert row.field in ("title", "server", "banner"), row.id
        assert row.tier in tiers.PROMOTION_TIERS, row.id


def test_promotion_groups_follow_the_ruling():
    """Network and hypervisor products promote to infrastructure; printers and cameras to embedded."""
    for row in PROMOTION_PATTERNS:
        group = row.id.split("-")[0]
        assert {"net": INFRASTRUCTURE, "hv": INFRASTRUCTURE, "prn": EMBEDDED, "cam": EMBEDDED}[group] == row.tier, row.id


def test_the_tables_are_frozen():
    with pytest.raises(Exception):
        PROMOTION_PATTERNS[0].tier = INFRASTRUCTURE
    with pytest.raises(Exception):
        OT_MEDICAL_TEXT[0].id = "x"
    with pytest.raises(Exception):
        OLD_SOFTWARE[0].product = "x"


def test_no_site_key_reaches_the_tables():
    """:128 of the spec: the promotion patterns, old-software table and OT/medical list are built in, with no site key.
    The module reads no file, so nothing a site writes can add a row."""
    text = (REPO / "scanengine" / "lightjudge.py").read_text()
    for word in ("load(", "rules.yml", "site.yml", "yaml", "json", "environ"):
        assert word not in text, word


# --- OT/medical text: every row a hit and a near-miss ------------------------------------------------------------------

OT_HIT = {
    "ot-siemens-simatic": "SIMATIC S7 web server",
    "ot-siemens-s7": "Siemens S7-1500 PLC",
    "ot-siemens-wincc": "WinCC WebNavigator",
    "ot-rockwell": "Rockwell Automation",
    "ot-allen-bradley": "Allen-Bradley 1756-EN2T",
    "ot-factorytalk": "FactoryTalk View SE",
    "ot-schneider-modicon": "Modicon M580",
    "ot-schneider-ecostruxure": "EcoStruxure Control Expert",
    "ot-honeywell-experion": "Honeywell Experion",
    "ot-abb-controller": "ABB AC500 web server",
    "ot-abb-800xa": "System 800xA",
    "ot-emerson-deltav": "DeltaV Operate",
    "ot-yokogawa": "Yokogawa CENTUM",
    "ot-mitsubishi-melsec": "MELSEC iQ-R",
    "ot-omron": "OMRON NJ501",
    "ot-beckhoff": "Beckhoff CX9020",
    "ot-beckhoff-twincat": "TwinCAT 3 runtime",
    "ot-wago": "WAGO 750-8202",
    "ot-phoenix-contact": "Phoenix Contact AXC F 2152",
    "ot-moxa": "Moxa NPort 5110",
    "med-ge-healthcare": "GE Healthcare CARESCAPE",
    "med-philips-intellispace": "Philips IntelliSpace Portal",
    "med-philips-intellivue": "IntelliVue MX450",
    "med-dicom": "DICOM gateway",
    "med-pacs": "Radiology PACS login",
    "med-pacs-picture-archiving": "Picture Archiving and Communication System",
    "med-draeger": "Draeger Infinity Gateway",
    "med-baxter": "Baxter Sigma Spectrum",
    "med-b-braun": "B. Braun Space",
}
OT_NEAR = {
    "ot-siemens-simatic": "Simaticx demo",
    "ot-siemens-s7": "Galaxy S7-edge review",
    "ot-siemens-wincc": "WinCCX",
    "ot-rockwell": "Rockwellian architecture",
    "ot-allen-bradley": "Allen Bradleys",
    "ot-factorytalk": "Factory Talk podcast",
    "ot-schneider-modicon": "Modiconnect",
    "ot-schneider-ecostruxure": "Eco Struxure",
    "ot-honeywell-experion": "Experion Technologies careers",
    "ot-abb-controller": "ABB Ltd careers",
    "ot-abb-800xa": "800xAB",
    "ot-emerson-deltav": "Delta Vision",
    "ot-yokogawa": "Yokogawara",
    "ot-mitsubishi-melsec": "Melsecure",
    "ot-omron": "Omronet",
    "ot-beckhoff": "Beckhoffer",
    "ot-beckhoff-twincat": "TwinCats",
    "ot-wago": "wagon wheel",
    "ot-phoenix-contact": "Phoenix Contacts list",
    "ot-moxa": "Kamoxa tea house",
    "med-ge-healthcare": "GE Appliances",
    "med-philips-intellispace": "IntelliSpaces",
    "med-philips-intellivue": "IntelliVuer",
    "med-dicom": "Dicomp",
    "med-pacs": "Impacs Solutions",
    "med-pacs-picture-archiving": "Picture Archive",
    "med-draeger": "Drager",
    "med-baxter": "Baxterville",
    "med-b-braun": "B. Braunstein",
}
# the pen's named near-misses: none of these is OT/medical text
PEN_NEAR = [
    "Philips 276E8V Monitor", "Philips Ambilight TV", "Philips Hue Bridge", "Siemens Gigaset N510 IP PRO",
    "Siemens OpenStage 40 SIP", "Gigaset", "OpenStage 60", "Siemens", "Philips", "ABB", "ABB Robotics careers",
    "Abbott Laboratories", "abbey road studios", "Abbey", "Moxanet", "pacsun store", "impacs", "Rockwell" + "er",
]


def test_every_ot_row_has_a_hit_and_a_near_miss():
    ids = {r.id for r in OT_MEDICAL_TEXT}
    assert set(OT_HIT) == ids
    assert set(OT_NEAR) == ids


@pytest.mark.parametrize("row_id", sorted(OT_HIT))
def test_an_ot_row_hits_its_text_in_any_case(row_id):
    text = OT_HIT[row_id]
    for variant in (text, text.upper(), text.lower(), f"[{text}]", f"Login - {text}"):
        assert row_id in ot_medical_ids(variant), variant


@pytest.mark.parametrize("row_id", sorted(OT_NEAR))
def test_an_ot_row_misses_its_near_miss(row_id):
    assert ot_medical_ids(OT_NEAR[row_id]) == (), (row_id, ot_medical_ids(OT_NEAR[row_id]))


@pytest.mark.parametrize("text", PEN_NEAR)
def test_the_pens_near_misses_are_not_ot(text):
    assert ot_medical_ids(text) == ()
    assert judge(http(title=text, server=text), RUN).ot_text is False


def test_bare_abb_siemens_and_philips_count_only_next_to_a_product_word():
    for bare in ("ABB", "Siemens", "Philips", "ABB Ltd", "Siemens AG", "Philips Healthcare"):
        assert ot_medical_ids(bare) == (), bare
    assert ot_medical_ids("Siemens SIMATIC HMI") == ("ot-siemens-simatic",)
    assert ot_medical_ids("Philips IntelliVue MX800") == ("med-philips-intellivue",)
    assert ot_medical_ids("ABB AC 800M") == ("ot-abb-controller",)
    assert ot_medical_ids("Dräger Delta") == ("med-draeger",)
    assert ot_medical_ids("DRÄGER") == ("med-draeger",)


@pytest.mark.parametrize("row_id", sorted(OT_HIT))
def test_ot_text_is_found_in_every_field(row_id):
    text = OT_HIT[row_id]
    assert judge(http(title=text), RUN).ot_text is True
    assert judge(http(server=text), RUN).ot_text is True
    assert judge(ssh(b"SSH-2.0-OpenSSH_8.4 " + text.encode()), RUN).ot_text is True
    assert judge(tls(make_cert(subject_o=text)), RUN).ot_text is True
    assert judge(tls(make_cert(issuer_cn=text)), RUN).ot_text is True


@pytest.mark.parametrize("row_id", sorted(OT_NEAR))
def test_ot_near_misses_are_not_found_in_any_field(row_id):
    text = OT_NEAR[row_id]
    reads = {**http(title=text, server=text), **ssh(b"SSH-2.0-OpenSSH_8.4 " + text.encode()),
             **tls(make_cert(subject_o=text, issuer_o=text))}
    assert judge(reads, RUN).ot_text is False


# --- promotion patterns: every row a hit and a near-miss -----------------------------------------------------------------

PROMO_HIT = {
    "net-mikrotik-webfig": ("title", "RouterOS router configuration page"),
    "net-mikrotik-ssh": ("banner", "SSH-2.0-ROSSSH"),
    "net-juniper-jweb": ("title", "Log In - Juniper Networks Web Management"),
    "net-fortigate": ("title", "FortiGate 60E"),
    "net-cisco-ios-ssh": ("banner", "SSH-1.99-Cisco-1.25"),
    "net-cisco-ios-server": ("server", "cisco-IOS"),
    "net-cisco-nxos": ("title", "Cisco NX-OS"),
    "net-ubiquiti-edgeos": ("title", "EdgeOS"),
    "net-ubiquiti-unifi": ("title", "UniFi Network"),
    "net-pfsense": ("title", "pfSense - Login"),
    "net-opnsense": ("title", "Login | OPNsense"),
    "hv-esxi": ("title", "VMware ESXi 7.0.3"),
    "hv-vcenter": ("title", "vSphere Client"),
    "hv-proxmox": ("title", "pve1.example.com - Proxmox Virtual Environment"),
    "hv-proxmox-api": ("server", "pve-api-daemon/3.0"),
    "prn-hp-ews": ("title", "HP Color LaserJet Pro MFP M479fdw"),
    "prn-brother-ews": ("title", "Brother HL-L2350DW series"),
    "cam-hikvision-model": ("title", "DS-2CD2143G0-I"),
    "cam-hikvision-server": ("server", "Hikvision-Webs"),
    "cam-axis": ("title", "AXIS M3045-V Network Camera"),
    "cam-dahua-model": ("title", "IPC-HDW2431T-AS"),
}
PROMO_NEAR = {
    "net-mikrotik-webfig": ("title", "MikroTik tips and tricks blog"),
    "net-mikrotik-ssh": ("banner", "SSH-2.0-ROSSSHX"),
    "net-juniper-jweb": ("title", "Juniper Berry Farm"),
    "net-fortigate": ("title", "FortiGate firewall review"),
    "net-cisco-ios-ssh": ("banner", "SSH-2.0-Cisco_Systems"),
    "net-cisco-ios-server": ("server", "cisco-IOS-XE-fan"),
    "net-cisco-nxos": ("title", "Cisco NX-OS release notes"),
    "net-ubiquiti-edgeos": ("title", "EdgeOS tutorial"),
    "net-ubiquiti-unifi": ("title", "UniFi Protect"),
    "net-pfsense": ("title", "pfSense documentation"),
    "net-opnsense": ("title", "OPNsense forum"),
    "hv-esxi": ("title", "VMware ESXi download"),
    "hv-vcenter": ("title", "vSphere Client download"),
    "hv-proxmox": ("title", "Proxmox Virtual Environment documentation"),
    "hv-proxmox-api": ("server", "pve-api-daemon"),
    "prn-hp-ews": ("title", "HP LaserJet drivers download"),
    "prn-brother-ews": ("title", "Brother Bear"),
    "cam-hikvision-model": ("title", "Hikvision"),
    "cam-hikvision-server": ("server", "Hikvision"),
    "cam-axis": ("title", "Axis Bank"),
    "cam-dahua-model": ("title", "Dahua"),
}
VENDORS = ["MikroTik", "Juniper", "Juniper Networks", "Fortinet", "Cisco", "Cisco Systems", "Ubiquiti", "Netgate",
           "Deciso", "VMware", "Proxmox", "HP", "Hewlett-Packard", "Brother", "Hikvision", "HIKVISION", "Axis", "AXIS",
           "Axis Communications", "Dahua", "Siemens"]


def test_every_promotion_row_has_a_hit_and_a_near_miss():
    ids = {r.id for r in PROMOTION_PATTERNS}
    assert set(PROMO_HIT) == ids
    assert set(PROMO_NEAR) == ids


@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_hits_its_product_form(row_id):
    field, text = PROMO_HIT[row_id]
    assert promotion_ids(field, text) == (row_id,)
    row = next(r for r in PROMOTION_PATTERNS if r.id == row_id)
    reads = {"title": http(title=text), "server": http(server=text), "banner": ssh(text.encode() + b"\r\n")}[field]
    assert judge(reads, RUN) == Reads(product_tier=row.tier, product_pattern=row_id)


@pytest.mark.parametrize("row_id", sorted(PROMO_NEAR))
def test_a_promotion_row_misses_its_near_miss(row_id):
    field, text = PROMO_NEAR[row_id]
    assert promotion_ids(field, text) == ()
    for f in ("title", "server", "banner"):
        assert promotion_ids(f, text) == (), (f, text)


@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_is_anchored_and_bound_to_its_field(row_id):
    field, text = PROMO_HIT[row_id]
    for other in {"title", "server", "banner"} - {field}:
        assert row_id not in promotion_ids(other, text)
    for wrapped in (f"x {text}", f"{text} x", f"{text}!", f"!{text}", f"{text}\n{text}"):
        assert row_id not in promotion_ids(field, wrapped), wrapped


@pytest.mark.parametrize("vendor", VENDORS)
def test_a_vendor_name_alone_never_promotes(vendor):
    """Pen Q2."""
    for field in ("title", "server", "banner"):
        for text in (vendor, vendor.upper(), vendor.lower(), f"{vendor} login", f"Welcome to {vendor}"):
            assert promotion_ids(field, text) == (), (field, text)
    assert judge({**http(title=vendor, server=vendor), **ssh(f"SSH-2.0-{vendor}".encode())}, RUN).product_tier is None


def test_an_unknown_field_matches_nothing():
    for field in ("Title", "cert", "", None, 1):
        assert promotion_ids(field, "EdgeOS") == ()


def test_promotion_text_is_cleaned_like_the_wire():
    assert promotion_ids("title", "  EdgeOS \t") == ("net-ubiquiti-edgeos",)
    assert promotion_ids("title", "Login |\x00OPNsense") == ("net-opnsense",)
    assert promotion_ids("title", "Login  |  OPNsense") == ("net-opnsense",)


# --- old software: every row a hit and a near-miss ---------------------------------------------------------------------

AGE_HIT = {
    "age-dropbear": [("dropbear", "2012.55"), ("dropbear", "2016.74"), ("Dropbear", "2014.63")],
    "age-boa": [("Boa", "0.94.14rc21"), ("Boa", "0.94.13"), ("boa", None), ("BOA", "1.0")],
    "age-rompager": [("RomPager", "4.07"), ("RomPager", "4.51"), ("RomPager", "2.10"), ("rompager", "4")],
}
AGE_NEAR = {
    "age-dropbear": [("dropbear", "2017.75"), ("dropbear", "2022.83"), ("dropbear", "0.52"), ("dropbear", None),
                     ("dropbear", "2014.63-ubnt"), ("dropbear", "2027.01"), ("dropbear", "1989.01"),
                     ("dropbear", "14.63"), ("dropbearx", "2012.55")],
    "age-boa": [("Boater", "1.0"), ("boa-constrictor", "1.0"), ("Boas", "0.94")],
    "age-rompager": [("RomPager", "5.40"), ("RomPager", "10.0"), ("RomPager", "abc"), ("RomPager", None),
                     ("RomPager", ""), ("RomPagerX", "4.07"), ("Allegro-RomPager", "4.07")],
}


def test_every_age_row_has_a_hit_and_a_near_miss():
    ids = {r.id for r in OLD_SOFTWARE}
    assert set(AGE_HIT) == ids == set(AGE_NEAR)


def test_the_settled_rows_only():
    """Pen Q1: no release years from memory. lighttpd, thttpd, mini_httpd and GoAhead wait for research request R21."""
    assert {r.product for r in OLD_SOFTWARE} == {"dropbear", "boa", "rompager"}
    for product in ("lighttpd", "thttpd", "mini_httpd", "GoAhead", "GoAhead-Webs", "OpenSSH", "Apache", "nginx"):
        assert not is_old(product, "1.0", RUN), product


@pytest.mark.parametrize("row_id", sorted(AGE_HIT))
def test_an_age_row_hits(row_id):
    for product, version in AGE_HIT[row_id]:
        assert is_old(product, version, RUN) is True, (product, version)


@pytest.mark.parametrize("row_id", sorted(AGE_NEAR))
def test_an_age_row_misses(row_id):
    for product, version in AGE_NEAR[row_id]:
        assert is_old(product, version, RUN) is False, (product, version)


def test_old_is_ten_years_before_the_run_year():
    assert is_old("dropbear", "2016.74", date(2026, 1, 1)) is True
    assert is_old("dropbear", "2017.75", date(2026, 12, 31)) is False
    assert is_old("dropbear", "2014.63", date(2023, 6, 1)) is False
    assert is_old("dropbear", "2014.63", date(2024, 6, 1)) is True
    assert is_old("dropbear", "2014.63", datetime(2024, 6, 1, tzinfo=timezone.utc)) is True


@pytest.mark.parametrize("bad", [None, "2026-12-02", 2026, object()])
def test_an_unreadable_run_date_ages_nothing(bad):
    assert is_old("dropbear", "2012.55", bad) is False
    assert is_old("boa", "0.94", bad) is False


def test_the_table_shape_maps_version_ranges_to_years():
    """A later commit adds the R21 rows as version ranges with a release year; the shape takes them today."""
    row = lightjudge.AgeRow(id="age-test", product="testd",
                            ranges=(lightjudge.VersionRange(low=(1,), below=(1, 4), year=2008),
                                    lightjudge.VersionRange(low=(1, 4), below=(2,), year=2020)))
    assert row.verdict("1.3.9", 2026) is True
    assert row.verdict("1.4", 2026) is False
    assert row.verdict("1.4", 2031) is True
    assert row.verdict("2.0", 2026) is False
    assert row.verdict("0.9", 2026) is False
    assert row.verdict("junk", 2026) is False


@pytest.mark.parametrize("banner, server, old", [
    (b"SSH-2.0-dropbear_2012.55\r\n", None, True), (b"SSH-2.0-dropbear_2019.78\r\n", None, False),
    (None, "Boa/0.94.14rc21", True), (None, "RomPager/4.07 UPnP/1.0", True), (None, "RomPager/5.40", False),
    (None, "lighttpd/1.4.35", False), (None, "Apache/2.2.3 (CentOS) Boa/0.94", True)])
def test_judge_finds_old_software_in_banners_and_server_headers(banner, server, old):
    reads = {**(ssh(banner) if banner else {}), **(http(server=server) if server else {})}
    assert judge(reads, RUN).old_software is old


def test_judge_takes_the_run_date_it_is_given():
    reads = ssh(b"SSH-2.0-dropbear_2014.63\r\n")
    assert judge(reads, date(2024, 1, 1)).old_software is True
    assert judge(reads, date(2023, 1, 1)).old_software is False


# --- judge: what counts ------------------------------------------------------------------------------------------------

def test_no_reads_is_no_verdict():
    assert judge({}, RUN) == Reads()


def test_the_unreadable_verdict_is_not_a_reads_so_after_reads_leaves_the_device_alone():
    """343-T4 Q2 (pen): judge's answer for input it cannot read at all is lightjudge.UNREADABLE, a frozen value that is
    not a tiers.Reads, so tiers._reads_ok fails and after_reads (unchanged) gives leave_alone."""
    u = lightjudge.UNREADABLE
    assert not isinstance(u, Reads) and tiers._reads_ok(u) is False
    assert isinstance(u.why, str) and u.why
    with pytest.raises(Exception):
        u.why = "x"
    for d in (decide(ROUTER), decide(CAMERA), decide(INFRA_BOX)):
        assert tiers.after_reads(d, u).tier == LEAVE_ALONE


@pytest.mark.parametrize("bad", [None, [], "x", 7, [((IP, 80, "http"), None)], MappingProxyType(http(title="EdgeOS"))])
def test_light_reads_that_are_not_a_dict_are_unreadable_and_leave_the_device_alone(bad):
    got = judge(bad, RUN)
    assert got is lightjudge.UNREADABLE
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(INFRA_BOX), got).tier == LEAVE_ALONE


def test_an_internal_exception_is_unreadable_and_leaves_the_device_alone(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("judge broke")
    monkeypatch.setattr(lightjudge, "_judge", boom)
    got = judge(http(title="EdgeOS"), RUN)
    assert got is lightjudge.UNREADABLE
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(CAMERA), got).tier == LEAVE_ALONE


def test_no_reads_made_changes_nothing():
    """None (the caller made no light read) and judge on an empty dict both leave the decision as it was."""
    assert judge({}, RUN) == Reads()
    for d in (decide(ROUTER), decide(CAMERA), decide(INFRA_BOX)):
        assert tiers.after_reads(d, None) == d
        assert tiers.after_reads(d, judge({}, RUN)) == d


ERRORS = ["timeout", "closed", "incomplete", "garbage", "stopped", "tls", "error", "no_banner", "too_large"]


@pytest.mark.parametrize("error", ERRORS)
def test_an_errored_answer_counts_for_ot_text_and_old_software_but_never_promotes(error):
    """343-T4 Q1 (pen): caution counts from any answer with readable text, whatever its error; promotion only from an
    answer whose error is None."""
    reads = {**http(title="SIMATIC S7-1500", server="Boa/0.94", error=error),
             **ssh(b"SSH-2.0-dropbear_2012.55\r\n", error=error), **tls(make_cert(subject_o="Moxa"), error=error)}
    assert judge(reads, RUN) == Reads(ot_text=True, old_software=True)
    assert judge(http(title="EdgeOS", error=error), RUN) == Reads()
    assert judge(ssh(b"SSH-2.0-ROSSSH\r\n", error=error), RUN) == Reads()
    assert judge(tls(make_cert(subject_o="Moxa"), error=error), RUN) == Reads(ot_text=True)
    assert judge(http(server="RomPager/4.07", error=error), RUN) == Reads(old_software=True)


def test_an_incomplete_simatic_title_leaves_the_device_alone():
    reads = judge(http(title="SIMATIC S7-1500", error="incomplete"), RUN)
    assert reads.ot_text is True
    assert tiers.after_reads(decide(ROUTER), reads).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(ROUTER, ot_light=True), reads, ot_light=True).tier == TRULY_FRAGILE


def test_an_errored_promotion_title_does_not_promote():
    reads = judge(http(title="RouterOS router configuration page", error="incomplete"), RUN)
    assert reads == Reads()
    assert tiers.after_reads(decide(ROUTER), reads) == decide(ROUTER)
    mixed = judge({**http(title="AXIS M3045-V Network Camera", error="timeout", port=8080), **http(title="EdgeOS")}, RUN)
    assert mixed == Reads(product_tier=INFRASTRUCTURE, product_pattern="net-ubiquiti-edgeos")   # only clean ones name


def test_an_errored_partial_dropbear_banner_is_old_software():
    for banner in (b"SSH-2.0-dropbear_2012.55", b"SSH-2.0-dropbear_2012.55 partial comm"):
        reads = judge(ssh(banner, error="incomplete"), RUN)
        assert reads.old_software is True
        assert tiers.after_reads(decide(INFRA_BOX), reads).tier == TRULY_FRAGILE


def test_an_errored_answer_with_unreadable_fields_or_certificate_blocks_promotion():
    for key, answer in (((IP2, 80, "http"), Odd(**{**GOOD_HTTP, "error": "incomplete", "title": b"SIMATIC"})),
                        ((IP2, 443, "tls"), Odd(kind="tls", error="timeout", cert_der=b"\x30\x03\x02\x01")),
                        ((IP2, 22, "ssh"), Odd(kind="ssh", error="incomplete", banner="SSH-2.0-dropbear_2012.55"))):
        assert judge({**http(title="EdgeOS"), key: answer}, RUN) == Reads()


def test_a_truncated_http_answer_still_counts():
    assert judge(http(title="EdgeOS", truncated=True), RUN).product_tier == INFRASTRUCTURE
    assert judge(http(title="WinCC", truncated=True), RUN).ot_text is True


def test_an_errored_read_does_not_block_another_reads_promotion():
    reads = {**http(title="EdgeOS"), **tls(None, error="timeout"), **ssh(b"", error="no_banner")}
    assert judge(reads, RUN) == Reads(product_tier=INFRASTRUCTURE, product_pattern="net-ubiquiti-edgeos")


class Odd:
    """An answer the judge cannot trust: any attribute set as given."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class Raising:
    def __getattr__(self, name):
        raise RuntimeError(name)


GOOD_HTTP = dict(kind="http", error=None, answered=True, title=None, server=None)
BAD_ENTRIES = {
    "kind-mismatch": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "kind": "ssh"})),
    "unknown-kind": ((IP, 80, "gopher"), Odd(**{**GOOD_HTTP, "kind": "gopher"})),
    "title-bytes": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "title": b"SIMATIC"})),
    "server-int": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "server": 7})),
    "error-int": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "error": 0})),
    "no-error": ((IP, 80, "http"), Odd(kind="http", title=None, server=None)),
    "banner-str": ((IP, 22, "ssh"), Odd(kind="ssh", error=None, banner="SSH-2.0-dropbear_2012.55")),
    "cert-str": ((IP, 443, "tls"), Odd(kind="tls", error=None, cert_der="30")),
    "cert-garbage": ((IP, 443, "tls"), Odd(kind="tls", error=None, cert_der=b"\x30\x03\x02\x01")),
    "raising": ((IP, 80, "http"), Raising()),
    "none": ((IP, 80, "http"), None),
    "key-short": ((IP, 80), LightAnswer(kind="http", error=None, answered=True)),
    "key-port-str": ((IP, "80", "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-port-bool": ((IP, True, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-ip-int": ((3221225994, 80, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-str": ("192.0.2.10:80:http", LightAnswer(kind="http", error=None, answered=True)),
}


@pytest.mark.parametrize("tag", sorted(BAD_ENTRIES))
def test_an_unreadable_answer_counts_for_nothing_and_blocks_promotion(tag):
    """343-T4 Q2: one bad entry only blocks promotion; it never forces leave_alone. The tier stays as earned."""
    key, answer = BAD_ENTRIES[tag]
    reads = {**http(title="EdgeOS", ip=IP2, port=8080), key: answer}
    got = judge(reads, RUN)
    assert got == Reads() and tiers._reads_ok(got)
    assert tiers.after_reads(decide(ROUTER), got) == decide(ROUTER)          # rule 4: not promoted, not left alone
    assert tiers.after_reads(decide(CAMERA), got) == decide(CAMERA)          # rule 3: embedded, as earned
    assert tiers.after_reads(decide(INFRA_BOX), got) == decide(INFRA_BOX)    # rule 3: infrastructure, as earned


def test_an_unreadable_answer_does_not_hide_other_answers_caution():
    key, answer = BAD_ENTRIES["raising"]
    reads = {key: answer, **http(title="SIMATIC", server="Boa/0.94", ip=IP2, port=8080)}
    assert judge(reads, RUN) == Reads(ot_text=True, old_software=True)


def test_no_certificate_is_not_unreadable():
    for der in (None, b""):
        assert judge({**tls(der), **http(title="EdgeOS")}, RUN).product_tier == INFRASTRUCTURE


def test_an_unreadable_run_date_blocks_promotion_but_not_ot_text():
    """Old software cannot be judged without a run date, and it must beat a promotion: no promotion (fail closed)."""
    for bad in (None, "2026-12-02", 2026):
        assert judge(http(title="EdgeOS"), bad) == Reads()
        assert judge(http(title="WinCC"), bad) == Reads(ot_text=True)


def test_two_tiers_named_is_no_promotion():
    """[J, pen agreed]: a device that looks like a router and a camera at once is not promoted."""
    reads = {**http(title="EdgeOS"), **http(title="AXIS M3045-V Network Camera", port=8080)}
    assert judge(reads, RUN) == Reads()


def test_one_tier_named_by_several_patterns_records_every_id_in_table_order():
    a = {**http(title="vSphere Client", port=8080), **http(title="EdgeOS", port=443), **ssh(b"SSH-2.0-ROSSSH\r\n")}
    b = dict(reversed(list(a.items())))
    want = Reads(product_tier=INFRASTRUCTURE,
                 product_pattern="net-mikrotik-ssh,net-ubiquiti-edgeos,hv-vcenter")
    assert [r.id for r in PROMOTION_PATTERNS].index("net-mikrotik-ssh") < \
        [r.id for r in PROMOTION_PATTERNS].index("net-ubiquiti-edgeos") < \
        [r.id for r in PROMOTION_PATTERNS].index("hv-vcenter")
    assert judge(a, RUN) == judge(b, RUN) == want


def test_judge_never_raises_and_gives_a_readable_reads_or_the_unreadable_verdict():
    class BadDict(dict):
        def items(self):
            raise RuntimeError("items")

        def __iter__(self):
            raise RuntimeError("iter")

    cases = [None, {}, BadDict(http(title="EdgeOS")), *({k: v} for k, v in BAD_ENTRIES.values()),
             http(title="x" * 100000), http(server="Boa/" + "1." * 50000), ssh(b"SSH-2.0-" + b"\xff" * 100000),
             tls(b"\x30\x84\xff\xff\xff\xff"), {(IP, 80, "http"): LightAnswer(kind="http", error=None, answered=True,
                                                                           title="EdgeOS", server="Boa/0.9")}]
    for case in cases:
        got = judge(case, RUN)
        if type(case) is dict:
            assert tiers._reads_ok(got), case                   # a dict is judged entry by entry
        else:
            assert got is lightjudge.UNREADABLE, case            # None, a dict subclass: not judged at all


def test_judge_caps_long_text_before_matching():
    """A title past the cap is matched on its first 256 characters only (the wire already caps it)."""
    assert judge(http(title="x" * 300 + " SIMATIC"), RUN).ot_text is False
    assert judge(http(title="SIMATIC " + "x" * 300), RUN).ot_text is True


# --- I7: through judge, then tiers.after_reads, with the real built-in decisions ---------------------------------------

MAC = "00:10:00:00:00:01"


def dev(ports, vendor) -> dict:
    return {"id": IP, "ips": [IP], "macs": [MAC], "vendor": vendor, "os_family_guess": None, "ttl_families": [],
            "names": {"netbios": None, "rdp": None, "tls": []}, "hypervisor": None, "role": None,
            "ports": [{"port": p, "proto": "tcp", "product": ""} for p in ports]}


def decide(device, **kw) -> Decision:
    sigs = tuple(s.id for s in RS.fragile if fragile_hit(device, s.when) is not None)
    return tiers.decide(device, sigs, RS, **kw)


ROUTER = dev([22, 80], "TP-LINK TECHNOLOGIES CO.,LTD.")         # nothing earned: rule 4 (I16)
CAMERA = dev([80, 554], "Hangzhou Hikvision Digital Technology Co.,Ltd.")    # earned embedded: rule 3
OT_BOX = dev([502, 80], "Acme Widgets Ltd")                    # forced OT: rule 1, or rule 2 under fragile_ot_light
INFRA_BOX = dev([22, 443], "NETGEAR")                          # earned infrastructure: rule 3 (Ruling 4)


def test_the_fixture_decisions():
    assert (decide(ROUTER).tier, decide(ROUTER).rule, decide(ROUTER).promotable) == (TRULY_FRAGILE, 4, True)
    assert (decide(CAMERA).tier, decide(CAMERA).rule) == (EMBEDDED, 3)
    assert (decide(INFRA_BOX).tier, decide(INFRA_BOX).rule) == (INFRASTRUCTURE, 3)
    assert (decide(OT_BOX).tier, decide(OT_BOX, ot_light=True).tier, decide(OT_BOX, ot_light=True).rule) == \
        (LEAVE_ALONE, TRULY_FRAGILE, 2)


def test_i7_a_promotion_pattern_alone_promotes_a_rule_4_device():
    reads = judge(http(title="RouterOS router configuration page"), RUN)
    got = tiers.after_reads(decide(ROUTER), reads)
    assert (got.tier, got.rule) == (INFRASTRUCTURE, 5) and "net-mikrotik-webfig" in got.why


def test_i7_ot_text_blocks_promotion():
    """A device with a MikroTik title AND a SIMATIC certificate subject: leave_alone, or truly_fragile under ot_light."""
    reads = judge({**http(title="RouterOS router configuration page"),
                   **tls(make_cert(subject_cn="SIMATIC S7-1500", subject_o="Siemens AG"))}, RUN)
    assert reads.ot_text is True and reads.product_tier == INFRASTRUCTURE      # judged faithfully; the order is tiers'
    assert tiers.after_reads(decide(ROUTER), reads).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(ROUTER, ot_light=True), reads, ot_light=True).tier == TRULY_FRAGILE
    assert tiers.after_reads(decide(CAMERA), reads).tier == LEAVE_ALONE


def test_i7_ot_text_in_a_banner_or_server_header_blocks_promotion_too():
    for reads in ({**http(title="EdgeOS"), **ssh(b"SSH-2.0-OpenSSH_8.4 Moxa\r\n")},
                  {**http(title="EdgeOS", server="WAGO-Webserver")}):
        assert tiers.after_reads(decide(ROUTER), judge(reads, RUN)).tier == LEAVE_ALONE


def test_i7_old_software_beats_a_promotion_pattern():
    """A dropbear 2012 banner and a run in 2026: truly_fragile, not promoted."""
    reads = judge({**http(title="RouterOS router configuration page"), **ssh(b"SSH-2.0-dropbear_2012.55\r\n")}, RUN)
    assert reads.old_software is True and reads.product_tier == INFRASTRUCTURE
    got = tiers.after_reads(decide(ROUTER), reads)
    assert (got.tier, got.rule) == (TRULY_FRAGILE, 5) and "old" in got.why
    assert tiers.after_reads(decide(CAMERA), reads).tier == TRULY_FRAGILE        # an earned tier is demoted too


def test_i7_promotion_happens_only_for_a_rule_4_decision():
    reads = judge(http(title="RouterOS router configuration page"), RUN)
    assert tiers.after_reads(decide(CAMERA), reads).tier == EMBEDDED                # rule 3: unchanged
    assert tiers.after_reads(decide(OT_BOX), reads).tier == LEAVE_ALONE             # rule 1: unchanged
    assert tiers.after_reads(decide(OT_BOX, ot_light=True), reads, ot_light=True).tier == TRULY_FRAGILE   # rule 2
    camera_reads = judge(http(title="AXIS M3045-V Network Camera"), RUN)
    assert tiers.after_reads(decide(ROUTER), camera_reads).tier == EMBEDDED


def test_i7_two_tiers_leave_a_rule_4_device_truly_fragile():
    reads = judge({**http(title="EdgeOS"), **http(title="AXIS M3045-V Network Camera", port=8080)}, RUN)
    assert tiers.after_reads(decide(ROUTER), reads).tier == TRULY_FRAGILE
