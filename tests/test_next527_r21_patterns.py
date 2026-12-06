"""NEXT 527 (C6 data; R21 promotion-pattern fixes + OLD_SOFTWARE release years; r1: safety review fix round).
One row per changed, added or dropped PROMOTION_PATTERNS entry (title in -> id/tier out), near-miss titles that promote
nothing, the raw title extractor for the VMware JS-literal titles, the fragile-host guarantee (a promotion only raises a
rule-4 tier, never scope/deny/fragile), and the PRODUCTS map staying in step with the patterns. r1: the two model forms
R21 found no capture for are HOLD_ONLY (MF1), RomPager 4.34-4.99 stays old (MF2), earliest-year ranges (Minor 3).
Made-up product strings only; documentation addresses."""
from datetime import date

import pytest

from scanengine import lightjudge, tiers
from scanengine.lightjudge import OLD_SOFTWARE, PROMOTION_PATTERNS, is_old, promotion_ids
from scanengine.lightwire import LightAnswer, _title
from scanengine.rules import fragile_hit, load
from scanengine.tiers import EMBEDDED, INFRASTRUCTURE, LEAVE_ALONE, TRULY_FRAGILE, Reads
from test_next343_t4_judge import RUN, decide, dev

REPO_RULES = load(__import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "rules.yml")


def _tier(field, text):
    ids = promotion_ids(field, text)
    assert len(ids) <= 1, (text, ids)
    if not ids:
        return None
    row = next(r for r in PROMOTION_PATTERNS if r.id == ids[0])
    return row.id, row.tier


# --- every changed / added row: title (or server) in -> id and tier out -----------------------------------------------
@pytest.mark.parametrize("field,text,want", [
    # changed
    ("title", "Juniper Web Device Manager", ("net-juniper-jweb", INFRASTRUCTURE)),
    ("title", "Log In - Juniper Web Device Manager", ("net-juniper-jweb", INFRASTRUCTURE)),
    ("title", '" + ID_EESX_Welcome + "', ("hv-esxi", INFRASTRUCTURE)),
    ("title", '" + ID_VC_Welcome + "', ("hv-vcenter", INFRASTRUCTURE)),
    ("server", "cisco-IOS", ("net-cisco-ios-server", INFRASTRUCTURE)),
    ("server", "cisco-IOS/12.1 HTTP-server/1.0(1)", ("net-cisco-ios-server", INFRASTRUCTURE)),
    ("title", "HP LaserJet M1536dnf MFP 192.0.2.1", ("prn-hp-ews", EMBEDDED)),
    ("title", "HP LaserJet M1536dnf MFP\xa0\xa0\xa0192.0.2.1", ("prn-hp-ews", EMBEDDED)),
    ("title", "HP LaserJet M1536dnf MFP&nbsp;&nbsp;&nbsp;192.0.2.1", ("prn-hp-ews", EMBEDDED)),
    ("title", "HP Color LaserJet Pro MFP M479fdw", ("prn-hp-ews", EMBEDDED)),       # the form before R21
    # added
    ("title", "MikroTik SwOS", ("net-mikrotik-swos", INFRASTRUCTURE)),
    ("title", "Ubiquiti EdgeSwitch", ("net-ubiquiti-edgeswitch", INFRASTRUCTURE)),
    ("title", "UniFi Security Gateway", ("net-ubiquiti-usg", INFRASTRUCTURE)),
    ("title", "Netgate pfSense Plus - Login", ("net-pfsense-plus", INFRASTRUCTURE)),
    ("title", "| OPNsense", ("net-opnsense-short", INFRASTRUCTURE)),
])
def test_changed_and_added_rows_hit_their_id_and_tier(field, text, want):
    assert _tier(field, text) == want


# --- dropped rows: no capture, no promotion -----------------------------------------------------------------------------
@pytest.mark.parametrize("field,text", [
    ("title", "Cisco NX-OS"), ("title", "Cisco Nexus 1000V"),
    ("title", "DS-2CD2143G0-I"), ("title", "HIKVISION DS-2CD2143G0-I"),
    ("title", "Dahua IPC-HDW2431T-AS"), ("title", "IPC-HDW2431T-AS"),
])
def test_dropped_rows_promote_nothing(field, text):
    assert promotion_ids(field, text) == ()
    assert {r.id for r in PROMOTION_PATTERNS}.isdisjoint({"net-cisco-nxos", "cam-hikvision-model",
                                                          "cam-dahua-model"})


# --- dropped rows: hold-only, never promote (NEXT 527 r1 MF1) -------------------------------------------------------------
def test_the_dropped_model_forms_still_hold_but_never_promote():
    """R21 only approved dropping them as PROMOTION patterns (safety MF1): a camera model title on another port must
    still hold the device for good (I-CEIL-12/-13), and in a clean text it still blocks another tier's promotion."""
    for title, row_id in (("DS-2CD2032-I", "cam-hikvision-model"),
                          ("HIKVISION DS-2CD2143G0-I", "cam-hikvision-model"),
                          ("Dahua IPC-HDW2431T-AS", "cam-dahua-model"),
                          ("IPC-HFW1230S", "cam-dahua-model")):
        reads = {("192.0.2.10", 80, "http"): LightAnswer(kind="http", error=None, answered=True, title=title)}
        assert lightjudge.embedded_hits(reads) == (row_id,)
        assert lightjudge.judge(reads, RUN).product_tier is None
        assert lightjudge.judge(reads, RUN).product_pattern is None
        assert promotion_ids("title", title) == ()
        assert row_id in {r.id for r in lightjudge.HOLD_ONLY_PATTERNS}
        assert row_id in {r.id for r in lightjudge.EMBEDDED_PATTERNS}
        assert row_id not in {r.id for r in PROMOTION_PATTERNS}
    # two tiers on one device (ROSSSH + a model title): no promotion, hold says camera (P1)
    reads = {("192.0.2.10", 22, "ssh"): LightAnswer(kind="ssh", error=None, answered=True,
                                                    banner=b"SSH-2.0-ROSSSH\r\n"),
             ("192.0.2.10", 8080, "http"): LightAnswer(kind="http", error=None, answered=True,
                                                       title="DS-2CD2032-I")}
    got = lightjudge.judge(reads, RUN)
    assert got.product_tier is None and lightjudge.embedded_hits(reads) == ("cam-hikvision-model",)
    # NEXT 527 r2 MF-A: a clean hold-only model title also blocks another class's promotion (the pre-527 two-class
    # earning refusal), on the clean HP and Brother forms as well as the errored veto above
    for printer in ("HP Color LaserJet Pro MFP M479fdw", "Brother HL-L2350DW series"):
        for camera in ("DS-2CD2032-I", "Dahua IPC-HDW2431T-AS"):
            both = {("192.0.2.10", 80, "http"): LightAnswer(kind="http", error=None, answered=True, title=printer),
                    ("192.0.2.10", 8080, "http"): LightAnswer(kind="http", error=None, answered=True, title=camera)}
            judged = lightjudge.judge(both, RUN)
            assert judged.product_tier is None and judged.product_pattern is None
            rule4 = tiers.Decision(TRULY_FRAGILE, 4, "truly fragile: no signature earned a deeper tier", True)
            assert tiers.after_reads(rule4, judged).tier == TRULY_FRAGILE
    # an errored model title keeps its veto over a clean promotion (P2b input); an errored NX-OS title vetoes nothing
    errored = {("192.0.2.10", 80, "http"): LightAnswer(kind="http", error=None, answered=True, title="EdgeOS"),
               ("192.0.2.10", 8080, "http"): LightAnswer(kind="http", error="timeout", answered=True,
                                                          title="DS-2CD2032-I")}
    assert lightjudge.errored_tiers(errored) == frozenset({EMBEDDED})
    hp = {("192.0.2.10", 80, "http"): LightAnswer(kind="http", error=None, answered=True,
                                                  title="HP Color LaserJet Pro MFP M479fdw"),
          ("192.0.2.10", 8443, "http"): LightAnswer(kind="http", error="reset", answered=True, title="Cisco NX-OS")}
    assert lightjudge.errored_tiers(hp) == frozenset()


# --- near-miss titles: no promotion ------------------------------------------------------------------------------------
@pytest.mark.parametrize("field,text", [
    ("title", "Juniper Web Device Manager help"), ("title", "Log In - Juniper Web Device Manager x"),
    ("title", '" + ID_EESX_Welcome + " extra'), ("title", 'ID_VC_Welcome'),
    ("title", "VMware ESXi download"), ("title", "vSphere Client download"),
    ("server", "cisco-IOS-XE-fan"), ("server", "cisco-IOS/12x"), ("server", "x cisco-IOS"),
    ("title", "HP LaserJet M1536dnf MFP&nbsp;&nbsp;&nbsp;192.0.2.1 extra"),
    ("title", "HP LaserJet drivers download"),
    ("title", "MikroTik SwOS guide"), ("title", "Ubiquiti EdgeSwitch user guide"),
    ("title", "UniFi Security Gateway review"), ("title", "pfSense Plus - Login"),
    ("title", "| OPNsense forum"),
    ("title", "AXIS"),                                    # pen Q2: no vendor name alone
    ("title", "mikrotik routeros > administration"),       # not an approved R21 form
])
def test_near_miss_titles_do_not_promote(field, text):
    assert promotion_ids(field, text) == ()


# --- the title extractor keeps the raw JS-literal titles (what R21 says to check first) ----------------------------------
@pytest.mark.parametrize("body,want", [
    (b"<html><head><title>\" + ID_EESX_Welcome + \"</title></head></html>", '" + ID_EESX_Welcome + "'),
    (b"<title>\" + ID_VC_Welcome + \"</title>", '" + ID_VC_Welcome + "'),
    (b"<title>HP LaserJet M1536dnf MFP&nbsp;&nbsp;&nbsp;192.0.2.1</title>",
     "HP LaserJet M1536dnf MFP&nbsp;&nbsp;&nbsp;192.0.2.1"),
])
def test_the_wire_title_extractor_keeps_the_literal_text(body, want):
    title = _title(body)
    assert title == want
    assert promotion_ids("title", title) != () or want.startswith("HP")


# --- a promotion only raises a rule-4 tier; it never touches scope/deny/fragile ------------------------------------------
def test_a_promoted_device_with_a_fragile_decision_stays_fragile():
    """A rule-4 (promotable) device is raised; a decision that is not rule-4 promotable keeps exactly its tier."""
    promoted = lightjudge.judge({("192.0.2.10", 80, "http"): LightAnswer(
        kind="http", error=None, answered=True, scheme="http", status=200, title="MikroTik SwOS")}, RUN)
    assert promoted.product_tier == INFRASTRUCTURE
    router = dev([22, 80], "TP-LINK TECHNOLOGIES CO.,LTD.")             # rule 4: promotable
    assert (decide(router).tier, decide(router).rule, decide(router).promotable) == (TRULY_FRAGILE, 4, True)
    assert tiers.after_reads(decide(router), promoted).tier == INFRASTRUCTURE
    camera = dev([80, 554], "Hangzhou Hikvision Digital Technology Co.,Ltd.")   # rule 3: earned embedded, not promotable
    assert tiers.after_reads(decide(camera), promoted) == decide(camera)
    ot = dev([502, 80], "Acme Widgets Ltd")                              # forced OT: leave_alone
    assert tiers.after_reads(decide(ot), promoted).tier == LEAVE_ALONE
    # an errored answer never promotes, whatever its title
    errored = lightjudge.judge({("192.0.2.10", 80, "http"): LightAnswer(
        kind="http", error="timeout", answered=True, scheme="http", status=200, title="MikroTik SwOS")}, RUN)
    assert errored == Reads() and tiers.after_reads(decide(router), errored) == decide(router)


# --- PRODUCTS stays in step: every pattern id has a product row of its own tier and class, no orphan -------------------
def test_products_map_is_in_step_with_patterns():
    patterns = {p.id: p.tier for p in PROMOTION_PATTERNS}
    hold_only = {p.id: p.tier for p in lightjudge.HOLD_ONLY_PATTERNS}
    assert set(tiers.PRODUCTS) == set(patterns) | set(hold_only)
    assert not set(patterns) & set(hold_only)
    for pid, row in tiers.PRODUCTS.items():
        assert row.tier == (patterns | hold_only)[pid], pid
    assert {row.cls for pid, row in tiers.PRODUCTS.items() if pid in hold_only} == {"camera"}


# --- OLD_SOFTWARE: R21 VERIFIED/PARTIAL rows, UNVERIFIED out -------------------------------------------------------------
@pytest.mark.parametrize("product,version", [
    ("lighttpd", "1.4.16"), ("lighttpd", "1.4.35"), ("lighttpd", "1.4.43"),
    ("lighttpd", "1.4.0"), ("lighttpd", "1.4.15"),
    ("lighttpd", "1.4.44"),
    ("dropbear", "0.52"), ("dropbear", "2016.74"),
    ("thttpd", "2.25b"), ("thttpd", "2.26"), ("thttpd", "2.27"),
    ("mini_httpd", "1.25"),
    ("GoAhead", "2.1"), ("GoAhead-Webs", "2.5"),
    ("RomPager", "4.07"), ("RomPager", "4.33"),
    # NEXT 527 r1 MF2: the settled option (a) row keeps 4.34-4.99 old (R21 marks them UNVERIFIED, not new)
    ("RomPager", "4.34"), ("RomPager", "4.51"), ("Allegro-Software-RomPager", "4.51"),
])
def test_r21_verified_and_partial_rows_are_old(product, version):
    assert is_old(product, version, date(2026, 12, 4)) is True


def test_pen_q1_caution_starts_at_the_earliest_allowed_year():
    """Pen Q1: old is caution, so a range with uncertain years takes the earliest year (thttpd <=2.25b: 2001), and
    lighttpd 1.4.44 (2016-12-24) is old on the 4 Dec 2026 scan (at most 3 weeks early, the cautious side)."""
    assert is_old("lighttpd", "1.4.44", date(2026, 12, 4)) is True
    assert is_old("thttpd", "2.25b", date(2012, 6, 1)) is True
    assert is_old("thttpd", "2.25b", date(2010, 6, 1)) is False


def test_pen_q1_earliest_year_for_lighttpd_and_mini_httpd():
    """NEXT 527 r1 Minor 3: R21's ranges start in 2007 (lighttpd 1.4.0-1.4.43, VERIFIED part) and 2005
    (mini_httpd <=1.25), so a run before 2026 must still call them old (a clock without NTP)."""
    assert is_old("lighttpd", "1.4.20", date(2025, 6, 1)) is True
    assert is_old("lighttpd", "1.4.43", date(2025, 6, 1)) is True
    assert is_old("lighttpd", "1.4.43", date(2016, 6, 1)) is False       # 2007 is not old in 2016
    # 1.4.44 keeps its true year 2016 (released 2016-12-24): not old on a 2025 clock, old on the 2026 scan
    assert is_old("lighttpd", "1.4.44", date(2025, 6, 1)) is False
    assert is_old("lighttpd", "1.4.44", date(2026, 12, 4)) is True
    assert is_old("mini_httpd", "1.19", date(2025, 6, 1)) is True
    assert is_old("mini_httpd", "1.25", date(2025, 6, 1)) is True
    assert is_old("mini_httpd", "1.25", date(2014, 6, 1)) is False       # 2005 is not old in 2014


@pytest.mark.parametrize("product,version", [
    ("lighttpd", "1.4.45"), ("lighttpd", "1.4.85"),
    ("dropbear", "2017.75"), ("thttpd", "2.28"), ("thttpd", "2.29"), ("thttpd", "2.30"),
    ("mini_httpd", "1.27"), ("mini_httpd", "1.30"),
    ("GoAhead", "3.6.4"), ("GoAhead", "4.0"), ("GoAhead", "5.0.1"),
    ("RomPager", "5.40"),
])
def test_unverified_and_newer_rows_are_not_old(product, version):
    assert is_old(product, version, date(2026, 12, 4)) is False


def test_unverified_rows_stay_out_of_the_table():
    products = {r.product for r in OLD_SOFTWARE}
    assert "goahead" in products and "goahead-webs" in products
    assert "rompager" in products
    assert {r.product for r in OLD_SOFTWARE} == {"dropbear", "boa", "rompager", "lighttpd", "thttpd",
                                                 "mini_httpd", "goahead", "goahead-webs"}
    for row in OLD_SOFTWARE:
        for span in row.ranges:
            assert span.year is not None or span.old is True, (row.id, span)