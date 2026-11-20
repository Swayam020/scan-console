"""Site/engagement/ceiling min() for nuclei intensity. No network."""
import pytest

from scanengine.intensity import (DEFAULT_INTENSITY, Intensity, WEB_CONCURRENCY_CEILING,
                                  WEB_CONCURRENCY_DEFAULT, WEB_RPS_CEILING, WEB_RPS_DEFAULT,
                                  parse_intensity, resolve_intensity)


def test_defaults():
    assert DEFAULT_INTENSITY == Intensity(WEB_RPS_DEFAULT, WEB_CONCURRENCY_DEFAULT) == Intensity(50, 10)
    assert WEB_RPS_CEILING == 150 and WEB_CONCURRENCY_CEILING == 25


def test_parse_site_defaults_when_missing():
    assert parse_intensity(None, "site.yml", required=True) == DEFAULT_INTENSITY
    assert parse_intensity({}, "site.yml", required=True) == DEFAULT_INTENSITY
    assert parse_intensity({"web_rps": 80}, "site.yml", required=True) == Intensity(80, 10)
    assert parse_intensity({"web_concurrency": 20}, "site.yml", required=True) == Intensity(50, 20)


def test_parse_engagement_missing_is_none():
    assert parse_intensity(None, "eng.yml", required=False) is None


def test_parse_engagement_requires_both_keys():
    with pytest.raises(ValueError, match="web_concurrency"):
        parse_intensity({"web_rps": 40}, "eng.yml", required=False)


def test_parse_rejects_non_positive_and_unknown():
    with pytest.raises(ValueError, match="positive integer"):
        parse_intensity({"web_rps": 0, "web_concurrency": 10}, "site.yml", required=True)
    with pytest.raises(ValueError, match="positive integer"):
        parse_intensity({"web_rps": True, "web_concurrency": 10}, "site.yml", required=True)
    with pytest.raises(ValueError, match="unknown key"):
        parse_intensity({"web_rps": 10, "web_concurrency": 10, "web_burst": 1}, "site.yml",
                        required=True)


def test_resolve_defaults_unchanged():
    got, notes = resolve_intensity(DEFAULT_INTENSITY)
    # item 9: the only note is where tls_parallel came from
    assert got == DEFAULT_INTENSITY and notes == ["tls_parallel 4 = product default, not set in "
                                                  "site or engagement"]


def test_resolve_min_of_site_and_engagement():
    site, eng = Intensity(80, 20), Intensity(40, 25)
    got, notes = resolve_intensity(site, eng)
    assert got == Intensity(40, 20)
    assert any("caps the site" in n for n in notes)


def test_resolve_engagement_higher_than_site_does_not_raise():
    got, notes = resolve_intensity(Intensity(40, 8), Intensity(80, 20))
    assert got == Intensity(40, 8)
    assert [n for n in notes if "tls_parallel" not in n] == []   # min() keeps the site; no cap


def test_resolve_site_above_ceiling_is_clamped_and_noted():
    got, notes = resolve_intensity(Intensity(200, 40))
    assert got == Intensity(WEB_RPS_CEILING, WEB_CONCURRENCY_CEILING)
    assert any("web_rps 200 exceeds product ceiling 150" in n for n in notes)
    assert any("web_concurrency 40 exceeds product ceiling 25" in n for n in notes)


def test_resolve_engagement_and_ceiling_together():
    # site 200, engagement 180 → min 180, then ceiling 150
    got, notes = resolve_intensity(Intensity(200, 30), Intensity(180, 30))
    assert got == Intensity(150, 25)
    assert any("caps the site" in n for n in notes)
    assert any("clamped to 150" in n for n in notes)


# --- tls_parallel: testssl mass-mode MAX_PARALLEL (plan E) ----------------------------------
from scanengine.intensity import (TLS_PARALLEL_CEILING, TLS_PARALLEL_DEFAULT,  # noqa: E402
                                  tls_parallel_of)


def test_tls_parallel_default_four_ceiling_eight():
    assert TLS_PARALLEL_DEFAULT == 4 and TLS_PARALLEL_CEILING == 8
    assert DEFAULT_INTENSITY.tls_parallel is None and tls_parallel_of(DEFAULT_INTENSITY) == 4


def test_tls_parallel_parses_on_site_and_engagement():
    assert parse_intensity({"tls_parallel": 6}, "site.yml", required=True) == Intensity(50, 10, 6)
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8, "tls_parallel": 2}, "eng.yml",
                           required=False) == Intensity(40, 8, 2)
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8}, "eng.yml",
                           required=False).tls_parallel is None


@pytest.mark.parametrize("bad", [0, -1, True, False, "4", 2.5, None])
def test_tls_parallel_refuses_non_positive_ints(bad):
    with pytest.raises(ValueError, match="tls_parallel.*positive integer"):
        parse_intensity({"tls_parallel": bad}, "site.yml", required=True)


def test_tls_parallel_site_six_is_six():
    got, notes = resolve_intensity(Intensity(50, 10, 6))
    assert tls_parallel_of(got) == 6 and notes == []


def test_tls_parallel_site_twenty_clamps_to_eight_with_a_note():
    got, notes = resolve_intensity(Intensity(50, 10, 20))
    assert got.tls_parallel == 8 and tls_parallel_of(got) == 8
    assert any("tls_parallel 20 exceeds product ceiling 8" in n for n in notes)


def test_tls_parallel_engagement_caps_the_site():
    got, notes = resolve_intensity(Intensity(50, 10, 6), Intensity(50, 10, 2))
    assert got.tls_parallel == 2 and any("tls_parallel 2 caps" in n for n in notes)
    got, notes = resolve_intensity(Intensity(50, 10), Intensity(50, 10, 3))   # site default 4
    assert got.tls_parallel == 3
    got, notes = resolve_intensity(Intensity(50, 10, 2), Intensity(50, 10, 6))  # never raises
    assert got.tls_parallel == 2 and notes == []
    got, _ = resolve_intensity(Intensity(50, 10), Intensity(50, 10))
    assert got.tls_parallel is None and tls_parallel_of(got) == 4


def test_tls_parallel_of_never_exceeds_the_ceiling():
    # the guard's last cap, even for an Intensity built without resolve_intensity
    assert tls_parallel_of(Intensity(50, 10, 99)) == 8
    assert tls_parallel_of(Intensity(50, 10, 1)) == 1


TLS_DEFAULT_NOTE = "tls_parallel 4 = product default, not set in site or engagement"


def test_item9_a_product_default_tls_parallel_is_noted():
    """Spark item 9: an engagement approved before tls_parallel existed gets 4 silently; the run
    record (the engine's warnings) must say where the 4 came from."""
    _, notes = resolve_intensity(DEFAULT_INTENSITY)
    assert TLS_DEFAULT_NOTE in notes
    _, notes = resolve_intensity(Intensity(50, 10), Intensity(40, 10))   # neither sets it
    assert TLS_DEFAULT_NOTE in notes


def test_item9_no_default_note_when_site_or_engagement_set_it():
    assert TLS_DEFAULT_NOTE not in resolve_intensity(Intensity(50, 10, 4))[1]
    assert TLS_DEFAULT_NOTE not in resolve_intensity(Intensity(50, 10), Intensity(50, 10, 2))[1]


def test_item9_the_guards_ceiling_clamp_stays_quiet():
    from scanengine.intensity import clamp_to_ceiling
    assert clamp_to_ceiling(DEFAULT_INTENSITY)[1] == []     # printed on every nuclei call otherwise


# --- port_rate (naabu -rate) and httpx's own caps on the run's web limits (audit 5) ------------
from scanengine.intensity import (HTTPX_RPS_MAX, HTTPX_THREADS_MAX, PORT_RATE_CEILING,  # noqa: E402
                                  PORT_RATE_DEFAULT, httpx_limits, port_rate_of)


def test_port_rate_default_and_ceiling_are_both_300():
    """The rate naabu has always been forced with, now a cap a site or an engagement can lower."""
    assert PORT_RATE_DEFAULT == 300 and PORT_RATE_CEILING == 300
    assert DEFAULT_INTENSITY.port_rate is None and port_rate_of(DEFAULT_INTENSITY) == 300


def test_port_rate_parses_on_site_and_engagement():
    assert parse_intensity({"port_rate": 120}, "site.yml",
                           required=True) == Intensity(50, 10, None, 120)
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8, "port_rate": 60}, "eng.yml",
                           required=False) == Intensity(40, 8, None, 60)
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8}, "eng.yml",
                           required=False).port_rate is None


@pytest.mark.parametrize("bad", [0, -1, True, False, "300", 2.5, None])
def test_port_rate_refuses_non_positive_ints(bad):
    with pytest.raises(ValueError, match="port_rate.*positive integer"):
        parse_intensity({"port_rate": bad}, "site.yml", required=True)


def test_port_rate_site_above_the_ceiling_is_clamped_and_noted():
    got, notes = resolve_intensity(Intensity(50, 10, None, 400))
    assert got.port_rate == 300 and port_rate_of(got) == 300
    assert any("port_rate 400 exceeds product ceiling 300" in n for n in notes)


def test_port_rate_engagement_caps_the_site_and_never_raises():
    got, notes = resolve_intensity(Intensity(50, 10, None, 200), Intensity(50, 10, None, 100))
    assert got.port_rate == 100
    assert any("port_rate 100 caps the site port_rate 200" in n for n in notes)
    got, notes = resolve_intensity(Intensity(50, 10, None, 100), Intensity(50, 10, None, 200))
    assert got.port_rate == 100 and [n for n in notes if "port_rate" in n] == []
    got, notes = resolve_intensity(Intensity(50, 10), Intensity(50, 10, None, 500))
    assert got.port_rate == 300        # the site sets nothing: the product default, uncappable up


def test_port_rate_of_never_exceeds_the_ceiling():
    # the guard's last cap, even for an Intensity built without resolve_intensity
    assert port_rate_of(Intensity(50, 10, None, 9999)) == 300
    assert port_rate_of(Intensity(50, 10, None, 1)) == 1


def test_httpx_caps_are_the_ones_the_grammar_used_to_force():
    assert HTTPX_RPS_MAX == 50 and HTTPX_THREADS_MAX == 10


@pytest.mark.parametrize("intensity,want", [
    (DEFAULT_INTENSITY, ("50", "10")),          # unchanged from what the grammar forced
    (Intensity(80, 20), ("50", "10")),          # a louder site still gets a quiet httpx
    (Intensity(20, 4), ("20", "4")),            # a fragile network: httpx is quieter than before
    (Intensity(200, 40), ("50", "10"))])        # the product ceiling applies first
def test_httpx_limits_are_the_run_caps_never_above_httpx_own(intensity, want):
    assert tuple(map(str, httpx_limits(intensity))) == want


def test_an_unset_port_rate_adds_no_note():
    """port_rate 300 is what every run has done since M5, so saying so on every run is noise."""
    assert [n for n in resolve_intensity(DEFAULT_INTENSITY)[1] if "port_rate" in n] == []


# --- SAFE2: nmap takes the run's port_rate too, and a bounded host group --------------------------
from scanengine.intensity import NMAP_HOSTGROUP_MAX, nmap_limits    # noqa: E402


def test_nmap_hostgroup_bound_is_nmaps_own_group_for_a_top_ports_scan():
    """64 is the group nmap itself picks for a connect scan of 16 ports or more, so the bound only
    bites on a call with few ports, where nmap would otherwise grow the group towards 1024 hosts."""
    assert NMAP_HOSTGROUP_MAX == 64


@pytest.mark.parametrize("intensity,want", [
    (DEFAULT_INTENSITY, (300, 64)),                  # the same 300 pps naabu has always had
    (Intensity(50, 10, None, 100), (100, 64)),       # a site or an approval can only lower it
    (Intensity(50, 10, None, 9999), (300, 64)),      # and never above the product ceiling
    (Intensity(50, 10, None, 1), (1, 64))])
def test_nmap_limits_are_naabus_port_rate_and_the_hostgroup_bound(intensity, want):
    assert nmap_limits(intensity) == want
    assert nmap_limits(intensity)[0] == port_rate_of(intensity)    # one rate source, not two
