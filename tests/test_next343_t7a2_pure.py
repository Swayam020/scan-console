"""NEXT 343 T7a-2 (v6.1 §A.2 the embedded hold over every text; decisions-log 343-T4-PICKS (1) the errored veto and (3)
the NIT-A fix and NIT-B pins; pen T7A2-DESIGN-3D): two pure lightjudge helpers the guard's after-read re-judge uses.

- `embedded_hits(light_reads)`: the ids of every embedded-tier PROMOTION_PATTERNS row whose regex is FOUND (search, J1)
  in any text of any answer: clean, errored, cut or refused; title, Server header, SSH line, certificate names. Only to
  hold, never to promote. None when anything cannot be read (the guard then holds: "embedded").
- `errored_tiers(light_reads)`: the tiers of the patterns that FULLMATCH a text of an answer whose error is not None
  (pick 1: such a text of another tier than the clean hits vetoes the promotion; an errored text with no match does not).
- NIT-A: a CN, O or OU value of a string type with no codec is read as Latin-1 (whole False) instead of dropping both
  Names, so its OT text is still found and promotion stays blocked.
Documentation addresses only."""
from datetime import date

import pytest

from scanengine import lightjudge, tiers
from scanengine.lightwire import LightAnswer
from test_next343_t4_judge import ATTR, UTF8, _attrs, http, make_cert_attrs, ssh, tls

RUN = date(2026, 12, 2)
EMB, INF = tiers.EMBEDDED, tiers.INFRASTRUCTURE


# --- embedded_hits (A.2, J1: search) ---------------------------------------------------------------------------------
def test_a_clean_camera_title_is_a_hit():
    assert lightjudge.embedded_hits(http("DS-2CD2032-I")) == ("cam-hikvision-model",)
    assert lightjudge.embedded_hits(http("AXIS M3045-V Network Camera")) == ("cam-axis",)      # NEXT 527 addition


@pytest.mark.parametrize("error", ["timeout", "stopped", "reset", "too-long"])
def test_an_errored_answer_still_holds(error):
    assert lightjudge.embedded_hits(http("DS-2CD2032-I", error=error)) == ("cam-hikvision-model",)
    assert lightjudge.embedded_hits(http("AXIS M3045-V Network Camera", error=error)) == ("cam-axis",)


def test_the_hold_searches_inside_a_longer_text():
    """J1: search, not fullmatch: text around the product form still holds (never promotes)."""
    assert lightjudge.embedded_hits(http("Welcome to DS-2CD2032-I live view")) == ("cam-hikvision-model",)
    assert lightjudge.embedded_hits(http("Welcome to AXIS M3045-V Network Camera live view")) == ("cam-axis",)
    assert lightjudge.promotion_ids("title", "Welcome to DS-2CD2032-I live view") == ()
    assert lightjudge.promotion_ids("title", "Welcome to AXIS M3045-V Network Camera live view") == ()


def test_a_server_header_hit_and_a_truncated_answer_hold():
    assert lightjudge.embedded_hits(http(server="Hikvision-Webs", truncated=True)) == ("cam-hikvision-server",)


def test_a_hold_only_model_form_never_promotes():
    """NEXT 527 r1 MF1: R21 found no capture for these two forms, so they are in the hold tables only."""
    for title, row_id in (("DS-2CD2032-I", "cam-hikvision-model"),
                          ("HIKVISION DS-2CD2143G0-I", "cam-hikvision-model"),
                          ("Dahua IPC-HDW2431T-AS", "cam-dahua-model"),
                          ("IPC-HFW1230S", "cam-dahua-model")):
        assert lightjudge.embedded_hits(http(title)) == (row_id,)
        assert lightjudge.promotion_ids("title", title) == ()
        assert lightjudge.judge(http(title), RUN).product_tier is None
    assert not {row.id for row in lightjudge.PROMOTION_PATTERNS} & {"cam-hikvision-model", "cam-dahua-model"}
    # their base PRODUCTS rows stay for the hold's class (guard._hold_class); judge never names them, so no promotion
    assert {"cam-hikvision-model", "cam-dahua-model"} <= set(tiers.PRODUCTS)
    assert lightjudge.judge(http("DS-2CD2032-I"), RUN).product_pattern is None


def test_a_title_past_the_promotion_cap_still_holds():
    assert lightjudge.embedded_hits(http("x" * 300 + " HP LaserJet Pro M404")) == ("prn-hp-ews",)


def test_a_certificate_name_holds():
    der = make_cert_attrs(_attrs((ATTR["CN"], UTF8, b"AXIS M1065-L Network Camera")))
    assert lightjudge.embedded_hits(tls(der)) == ("cam-axis",)


def test_an_ssh_line_is_searched_too():
    reads = ssh(b"SSH-2.0-OpenSSH_9.6 Dahua IPC-HDW2431T-AS\r\n")
    assert lightjudge.embedded_hits(reads) == ("cam-dahua-model",)
    reads = ssh(b"SSH-2.0-OpenSSH_9.6 AXIS M3045-V Network Camera\r\n")
    assert lightjudge.embedded_hits(reads) == ("cam-axis",)


def test_an_ssh_line_is_searched_as_utf8_too():
    """r1 (r0 N8, R7): a no-break space inside the product words is found only in the line's UTF-8 view."""
    assert lightjudge.embedded_hits(ssh(b"SSH-2.0-x HP\xc2\xa0LaserJet Pro M404\r\n")) == ("prn-hp-ews",)


def test_hits_come_in_table_order_from_every_answer():
    reads = http("Brother HL-L2350DW series") | http(server="Hikvision-Webs", port=8080)
    assert lightjudge.embedded_hits(reads) == ("prn-brother-ews", "cam-hikvision-server")


@pytest.mark.parametrize("reads", [http("FortiGate"), http("VMware ESXi"), ssh(b"SSH-2.0-ROSSSH\r\n"), {},
                                   http("HP Printer"), http(None, None)])
def test_infrastructure_or_no_product_text_is_no_hit(reads):
    assert lightjudge.embedded_hits(reads) == ()


@pytest.mark.parametrize("reads", [None, [], "x", {("192.0.2.10", 80): LightAnswer(kind="http", error=None,
                                                                                    answered=True)},
                                   {("192.0.2.10", 80, "http"): object()},
                                   {("192.0.2.10", 80, "http"): LightAnswer(kind="tls", error=None, answered=True)},
                                   {("192.0.2.10", 443, "tls"): LightAnswer(kind="tls", error=None, answered=True,
                                                                           cert_der=b"\x30\x03\x01\x01\x00")}])
def test_anything_it_cannot_read_is_none(reads):
    """The guard holds on None ("embedded"): an unread text could have named a camera."""
    assert lightjudge.embedded_hits(reads) is None


def test_an_internal_error_is_none(monkeypatch):
    monkeypatch.setattr(lightjudge, "_clean", lambda *a, **k: 1 / 0)
    assert lightjudge.embedded_hits(http("DS-2CD2032-I")) is None
    assert lightjudge.embedded_hits(http("AXIS M3045-V Network Camera")) is None


# --- errored_tiers (343-T4-PICKS (1)) --------------------------------------------------------------------------------------
def test_an_errored_text_that_fullmatches_gives_its_tier():
    assert lightjudge.errored_tiers(http("FortiGate", error="timeout")) == frozenset({INF})
    assert lightjudge.errored_tiers(http("DS-2CD2032-I", error="reset")) == frozenset({EMB})
    assert lightjudge.errored_tiers(http("AXIS M3045-V Network Camera", error="reset")) == frozenset({EMB})


def test_a_clean_answer_gives_nothing():
    assert lightjudge.errored_tiers(http("FortiGate") | http("DS-2CD2032-I", port=8080)) == frozenset()
    assert lightjudge.errored_tiers(http("FortiGate") | http("AXIS M3045-V Network Camera", port=8080)) == frozenset()


def test_an_errored_text_with_no_fullmatch_gives_nothing():
    """Fullmatch, not search (pick 1: cautious and cheap; D1: no match, no veto)."""
    assert lightjudge.errored_tiers(http("my FortiGate box", error="timeout")) == frozenset()
    assert lightjudge.errored_tiers(http("Login", error="timeout")) == frozenset()


def test_an_errored_banner_and_server_count():
    reads = ssh(b"SSH-2.0-ROSSSH\r\n", error="timeout") | http(server="Hikvision-Webs", error="reset", port=8080)
    assert lightjudge.errored_tiers(reads) == frozenset({INF, EMB})


@pytest.mark.parametrize("reads", [None, "x", {("192.0.2.10", 80, "http"): object()}])
def test_errored_tiers_of_what_it_cannot_read_is_none(reads):
    """The guard reads None as a veto (fail closed)."""
    assert lightjudge.errored_tiers(reads) is None


# --- NIT-A (343-T4-PICKS (3)): a labeled value of no known string type -----------------------------------------------------
@pytest.mark.parametrize("tag", [0x12, 0x15, 0x19, 0x1B])     # NumericString, VideotexString, GraphicString, GeneralString
def test_a_labeled_value_of_no_codec_keeps_both_names(tag):
    der = make_cert_attrs(_attrs((ATTR["CN"], UTF8, b"SIMATIC S7-1500")), _attrs((ATTR["O"], tag, b"12345")))
    names = lightjudge.cert_names(der)
    assert names is not None and "SIMATIC S7-1500" in names[0] and names[1] is False
    reads = lightjudge.judge(tls(der), RUN)
    assert reads.ot_text is True and reads.product_tier is None


def test_a_labeled_value_of_no_codec_blocks_promotion():
    der = make_cert_attrs(_attrs((ATTR["CN"], 0x12, b"12345")))
    reads = lightjudge.judge(tls(der) | http("FortiGate"), RUN)
    assert reads.product_tier is None


# --- NIT-B pins (343-T4-PICKS (3)) ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("title, row_id", [("Allen‐​Bradley", "ot-allen-bradley"),
                                           ("ABB AC_800M", "ot-abb-controller")])
def test_nit_b_corners_are_ot_text(title, row_id):
    assert row_id in lightjudge.ot_medical_ids(title)
