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


# --- safety r0 (20c92632 APPROVE-WITH-NITS) -----------------------------------------------------------------------------

def test_r0_minor1_an_overlong_domain_lowercases_at_str_speed():
    """MINOR-1: the per-character generator cost ~200x str.lower (1 MB Domain + 1 MB SameSite: 0.44 s per call, and a row
    is reduced several times a run). bytes.lower() lowercases ASCII A-Z only, at C speed."""
    import time
    dotted_i = "\u0130"
    domain, samesite = f"Ex{KELVIN}AMPLE." * 300_000, f"LaX{dotted_i}" * 500_000
    start = time.perf_counter()
    (got,) = cookie_list(f"a=1; Domain={domain}; SameSite={samesite}")
    took = time.perf_counter() - start
    start = time.perf_counter()                       # the old per-character rule on the same two values: load scales both
    for val in (domain, samesite):
        "".join(c.lower() if c.isascii() else c for c in val)
    assert took < 0.5 * (time.perf_counter() - start)
    assert "domain=" + f"ex{KELVIN}ample." * 300_000 in got and "samesite=" + f"lax{dotted_i}" * 500_000 in got


@pytest.mark.parametrize("val", ["EXAMPLE.com", f"Ex{KELVIN}ample", "İSTANBUL", "\ud800Lax", "ÄſS", "", "LAX\x00"])
def test_r0_minor1_the_fast_lowercase_is_the_ascii_only_rule(val):
    assert cookie_list(f"a=1; SameSite={val}") == [f"a=; samesite={''.join(c.lower() if c.isascii() else c for c in val)}"]
