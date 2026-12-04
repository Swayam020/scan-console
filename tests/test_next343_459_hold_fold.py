"""NEXT 459 (C6, v6.1 §A.2 hold path): the embedded hold search reads case-folded, dash-normalised, entity-unescaped
and format-character-stripped views; the promotion search does not widen.

- `embedded_hits()`: every embedded row holds its product form in any case (upper, lower, swapcase), with any Unicode
  dash the table reads as "-" (`lightjudge._DASHES`, pinned at test_next343_t4_judge.py:1140), with HTML character
  references unescaped and with format characters (Cf) dropped — the views the OT search already builds. A near-miss
  still does not hold in any view.
- `promotion_ids()`/`judge()`: unchanged and exact. A case, dash, entity or zero-width variant of any promotion row's
  hit promotes nothing; the six embedded variants still hold (the hold widens, promotion does not).
- The table rule stays: every embedded row has a hit and a near-miss here.
Made-up product strings from the pinned tables; documentation addresses only (192.0.2.x)."""
from datetime import date

import pytest

from scanengine import lightjudge
from test_next343_t4_judge import (ATTR, HOLD_ONLY_HIT, HOLD_ONLY_NEAR, PROMO_HIT, PROMO_NEAR, UTF8, _attrs, http,
                                   make_cert_attrs, ssh, tls)
from scanengine.lightjudge import PROMOTION_PATTERNS

RUN = date(2026, 12, 2)
# NEXT 527 r1 (safety MF1): the hold table is the embedded PROMOTION rows plus the hold-only rows (no capture, no
# promotion); both are covered here, and only the promotion rows are in PROMO_HIT.
HITS = {**PROMO_HIT, **HOLD_ONLY_HIT}
NEARS = {**PROMO_NEAR, **HOLD_ONLY_NEAR}
EMB_ROWS = tuple(row.id for row in lightjudge.EMBEDDED_PATTERNS)
DASH_ROWS = tuple(row_id for row_id in EMB_ROWS if "-" in HITS[row_id][1])
INFRA_ROWS = tuple(sorted(set(PROMO_HIT) - set(EMB_ROWS)))
DASHES = tuple(lightjudge._DASHES)


def reads_for(field, text, *, error=None):
    """One light read carrying `text` in `field`: a title or Server header via http, an SSH line via ssh."""
    return {"title": http(title=text, error=error), "server": http(server=text, error=error),
            "banner": ssh(text.encode() + b"\r\n", error=error)}[field]


# --- the table rule: every embedded row is covered here ---------------------------------------------------------------
def test_the_hold_tests_cover_every_embedded_row():
    ids = {row.id for row in lightjudge.EMBEDDED_PATTERNS}
    assert ids == set(EMB_ROWS)
    assert ids <= set(HITS) and ids <= set(NEARS)


# --- the hold widens: every embedded row, every case ----------------------------------------------------------------
@pytest.mark.parametrize("row_id", EMB_ROWS)
@pytest.mark.parametrize("variant", ["exact", "upper", "lower", "swapcase"])
def test_every_embedded_row_holds_in_every_case(row_id, variant):
    field, hit = HITS[row_id]
    text = {"exact": hit, "upper": hit.upper(), "lower": hit.lower(), "swapcase": hit.swapcase()}[variant]
    assert row_id in lightjudge.embedded_hits(reads_for(field, text)), (row_id, variant)


# --- the hold widens: every Unicode dash the table already reads as "-" ----------------------------------------------
@pytest.mark.parametrize("row_id", DASH_ROWS)
@pytest.mark.parametrize("dash", DASHES)
def test_every_embedded_row_holds_with_every_unicode_dash(row_id, dash):
    field, hit = HITS[row_id]
    assert row_id in lightjudge.embedded_hits(reads_for(field, hit.replace("-", dash))), (row_id, hex(ord(dash)))


@pytest.mark.parametrize("row_id", DASH_ROWS)
def test_a_combined_case_and_dash_variant_holds(row_id):
    field, hit = HITS[row_id]
    variant = hit.replace("-", "\u2013").swapcase()
    assert row_id in lightjudge.embedded_hits(reads_for(field, variant)), row_id


# --- entity-escaped dashes and zero-width characters (pen Q2) ---------------------------------------------------------
@pytest.mark.parametrize("row_id,text", [
    ("prn-brother-ews", "Brother HL&#45;L2350DW series"),
    ("cam-hikvision-model", "DS&#45;2CD2143G0-I"),
    ("cam-hikvision-server", "Hikvision&#8211;Webs"),
    ("cam-axis", "AXIS M3045&#45;V Network Camera"),
    ("cam-dahua-model", "IPC&#45;HDW2431T-AS"),
])
def test_an_entity_escaped_dash_still_holds_and_never_promotes(row_id, text):
    field, _ = HITS[row_id]
    assert row_id in lightjudge.embedded_hits(reads_for(field, text)), row_id
    assert lightjudge.promotion_ids(field, text) == (), text
    assert lightjudge.judge(reads_for(field, text), RUN).product_tier is None, text


@pytest.mark.parametrize("row_id,text", [
    ("prn-hp-ews", "HP Color Laser\u200bJet Pro MFP M479fdw"),
    ("cam-hikvision-model", "DS\u200b-2CD2143G0-I"),
    ("cam-hikvision-server", "Hikvision-\u200bWebs"),
    ("cam-axis", "AXIS M3045-\u200bV Network Camera"),
])
def test_a_zero_width_character_inside_a_hit_still_holds_and_never_promotes(row_id, text):
    field, _ = HITS[row_id]
    assert row_id in lightjudge.embedded_hits(reads_for(field, text)), row_id
    assert lightjudge.promotion_ids(field, text) == (), text
    assert lightjudge.judge(reads_for(field, text), RUN).product_tier is None, text


def test_a_certificate_name_holds_through_case_dash_and_fold():
    der = make_cert_attrs(_attrs((ATTR["CN"], UTF8, "axis m1065\u2013l network camera".encode())))
    assert lightjudge.embedded_hits(tls(der)) == ("cam-axis",)


def test_an_ssh_banner_holds_through_case_dash_and_fold():
    assert lightjudge.embedded_hits(ssh(b"SSH-2.0-x dAhuA iPc\xe2\x80\x93hDW2431T-AS\r\n")) == ("cam-dahua-model",)
    assert lightjudge.embedded_hits(ssh(b"SSH-2.0-x aXiS m3045\xe2\x80\x93v NeTwOrK CaMeRa\r\n")) == ("cam-axis",)


def test_the_hold_rows_are_not_promotion_rows():
    """NEXT 527 r1 MF1: no capture, so a model form holds but never promotes (no id in PROMOTION_PATTERNS)."""
    for row_id, (field, hit) in HOLD_ONLY_HIT.items():
        assert row_id not in PROMO_HIT
        assert row_id in {row.id for row in lightjudge.HOLD_ONLY_PATTERNS}
        assert row_id in {row.id for row in lightjudge.EMBEDDED_PATTERNS}
        assert row_id not in lightjudge._PATTERN_BY_ID
        assert lightjudge.promotion_ids(field, hit) == ()
        assert lightjudge.judge(reads_for(field, hit), RUN).product_tier is None
        assert row_id in lightjudge.embedded_hits(reads_for(field, hit))
    assert {row.id for row in lightjudge.EMBEDDED_PATTERNS} == (
        {row.id for row in PROMOTION_PATTERNS if row.tier == lightjudge.EMBED}
        | set(HOLD_ONLY_HIT))


# --- the hold widens: an errored answer's variant holds too (A.2: whatever its error) ---------------------------------
@pytest.mark.parametrize("row_id", EMB_ROWS)
def test_an_errored_answer_with_a_variant_still_holds(row_id):
    field, hit = HITS[row_id]
    assert row_id in lightjudge.embedded_hits(reads_for(field, hit.swapcase(), error="timeout")), row_id


# --- the near-misses stay misses in every view ------------------------------------------------------------------------
@pytest.mark.parametrize("row_id", EMB_ROWS)
def test_every_embedded_near_miss_still_does_not_hold(row_id):
    field, near = NEARS[row_id]
    for text in (near, near.upper(), near.lower(), near.swapcase(), near.replace("-", "\u2013")):
        assert lightjudge.embedded_hits(reads_for(field, text)) == (), (row_id, text)


# --- the promotion search does not widen ------------------------------------------------------------------------------
@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_still_needs_its_exact_case(row_id):
    """The hold may widen; promotion must not: a case variant promotes nothing."""
    field, hit = HITS[row_id]
    for variant in (hit.upper(), hit.lower(), hit.swapcase()):
        if variant == hit:
            continue
        assert lightjudge.promotion_ids(field, variant) == (), (row_id, variant)
        assert lightjudge.judge(reads_for(field, variant), RUN).product_tier is None, (row_id, variant)


@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_still_misses_its_near_miss(row_id):
    field, near = PROMO_NEAR[row_id]
    assert lightjudge.promotion_ids(field, near) == ()


@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_still_hits_its_exact_form(row_id):
    field, hit = PROMO_HIT[row_id]
    assert lightjudge.promotion_ids(field, hit) == (row_id,)


@pytest.mark.parametrize("row_id", DASH_ROWS)
def test_a_dash_variant_of_a_promotion_hit_does_not_promote(row_id):
    field, hit = HITS[row_id]
    variant = hit.replace("-", "\u2013")
    assert lightjudge.promotion_ids(field, variant) == (), (row_id, variant)
    assert lightjudge.judge(reads_for(field, variant), RUN).product_tier is None, (row_id, variant)


@pytest.mark.parametrize("row_id", EMB_ROWS)
def test_an_embedded_promotion_variant_holds_but_does_not_promote(row_id):
    """The money test: the same case variant that holds must not promote."""
    field, hit = HITS[row_id]
    variant = hit.swapcase()
    assert row_id in lightjudge.embedded_hits(reads_for(field, variant))
    assert lightjudge.promotion_ids(field, variant) == ()
    assert lightjudge.judge(reads_for(field, variant), RUN).product_tier is None


# --- the hold never searches an infrastructure row (A.2: embedded-class rows only) -------------------------------------
@pytest.mark.parametrize("row_id", INFRA_ROWS)
def test_the_hold_never_searches_an_infrastructure_row(row_id):
    field, hit = HITS[row_id]
    for text in (hit, hit.upper(), hit.lower(), hit.swapcase(), hit.replace("-", "\u2013")):
        assert lightjudge.embedded_hits(reads_for(field, text)) == (), (row_id, text)
