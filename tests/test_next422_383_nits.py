"""NEXT 422 (383 critical r2 NITs; C6 follow-up, the cookie reduction feeds the web carry and the CDN edge labels):
- NIT-2: _cookie lowercased Domain/SameSite with str.lower(): U+212A KELVIN SIGN becomes ASCII 'k', so a joiner appeared
  after the reduction and cookie_list was not idempotent (fail-safe rescan). Only ASCII letters are lowercased now.
- NIT-4: cdn._cookie_names kept every non-blank split item; raw and reduced rows named different cookies. It now reads the
  names off webcarry.cookie_list, one rule for both.
- NIT-5: tests' FakeProc.kill left the leader alive, so six recover/Stop tests waited TOOLS_GONE_WAIT each.
Made-up values only."""
import pytest

from scanengine import cdn
from scanengine.webcarry import cookie_list, header_map

KELVIN = "K"


@pytest.mark.parametrize("raw", [f"a=1; Domain=x, {KELVIN}=1", f"a=1; SameSite=x, {KELVIN}=1",
                                 f"a=1; Domain=Ex{KELVIN}ample.COM", "a=1; Domain=EXAMPLE.com; SameSite=Lax"])
def test_nit2_cookie_list_is_idempotent_whatever_the_case_of_a_value(raw):
    once = cookie_list(raw)
    assert cookie_list(once) == once
    assert header_map({"Set-Cookie": once}) == header_map({"Set-Cookie": raw})


def test_nit2_ascii_still_lowercases_and_a_non_ascii_letter_stays():
    assert cookie_list("a=1; Domain=EXAMPLE.com; SameSite=Lax") == ["a=; domain=example.com; samesite=lax"]
    assert cookie_list(f"a=1; Domain=x{KELVIN}") == [f"a=; domain=x{KELVIN}"]


RAW_SHAPES = ["PLANTED", "=v", "a b=1", "sid=x,__cf_bm=1", "sid=1; Path=/, __cf_bm=2; HttpOnly", ["a=1", "b=2, c=3"],
              ["a=1", 5, None], None, "", f"a=1; Domain=x, {KELVIN}=1"]


@pytest.mark.parametrize("raw", RAW_SHAPES)
def test_nit4_cdn_names_the_cookies_the_carry_keeps(raw):
    assert cdn._cookie_names({"set_cookie": raw}) == [c.split("=", 1)[0] for c in cookie_list(raw if raw is not None
                                                                                                  else [])]


def test_nit4_a_raw_and_a_reduced_row_name_the_same_cookies():
    raw = "sid=abc; Path=/; HttpOnly, __cf_bm=xyz; Domain=EXAMPLE.com, PLANTED"
    assert cdn._cookie_names({"set_cookie": raw}) == cdn._cookie_names({"set_cookie": cookie_list(raw)}) \
        == ["sid", "__cf_bm"]


def test_nit5_a_killed_fake_group_is_gone():
    from test_manager import FakeProc
    fp = FakeProc(leaders=[4242])
    assert fp.session_id(4242) == 4242
    fp.kill(4242)
    assert fp.session_id(4242) != 4242 and fp.killed == [4242]
