"""Site/engagement/ceiling min() for nuclei intensity. No network."""
import pytest

from scanengine.intensity import (CEILINGS, KEYS, SCALE, TODAY, clamp_to_ceiling, slots_of,
                                  naabu_rate, nmap_max_rate, nuclei_rl,
                                  DEFAULT_INTENSITY, Intensity, WEB_CONCURRENCY_CEILING,
                                  WEB_CONCURRENCY_DEFAULT, WEB_RPS_CEILING, WEB_RPS_DEFAULT,
                                  parse_intensity, resolve_intensity, tls_parallel_source)


def test_defaults():
    # the *_DEFAULT names are the `today` preset's values; the product default is `scale`
    assert (WEB_RPS_DEFAULT, WEB_CONCURRENCY_DEFAULT) == (TODAY.web_rps, TODAY.web_concurrency) == (50, 10)
    assert DEFAULT_INTENSITY.preset == "scale"
    assert WEB_RPS_CEILING == 1600 and WEB_CONCURRENCY_CEILING == 25


def test_parse_site_defaults_when_missing():
    assert parse_intensity(None, "site.yml", required=True) == DEFAULT_INTENSITY
    assert parse_intensity({}, "site.yml", required=True) == DEFAULT_INTENSITY
    assert parse_intensity({"web_rps": 80}, "site.yml", required=True) == Intensity(80, preset="scale")
    assert parse_intensity({"web_concurrency": 20}, "site.yml",
                           required=True) == Intensity(None, 20, preset="scale")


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
    got, notes = resolve_intensity(parse_intensity({"preset": "today"}, "s", required=True))
    # nothing capped or clamped, so no notes (NEXT 76: no default tls_parallel note either)
    assert got == TODAY and notes == []
    got, notes = resolve_intensity(DEFAULT_INTENSITY)
    assert got == SCALE and notes == []


def test_resolve_min_of_site_and_engagement():
    site, eng = Intensity(80, 6, preset="scale"), Intensity(40, 25, preset="scale")
    got, notes = resolve_intensity(site, eng)
    assert (got.web_rps, got.web_concurrency) == (40, 6)
    assert any("caps the site" in n for n in notes)


def test_resolve_engagement_higher_than_site_does_not_raise():
    got, notes = resolve_intensity(Intensity(40, 8), Intensity(80, 20))
    assert (got.web_rps, got.web_concurrency) == (40, 8)
    assert notes == []                                           # min() keeps the site; no cap


def test_resolve_site_above_ceiling_is_clamped_and_noted():
    got, notes = clamp_to_ceiling(Intensity(2000, 40))
    assert (got.web_rps, got.web_concurrency) == (WEB_RPS_CEILING, WEB_CONCURRENCY_CEILING)
    assert any("web_rps 2000 exceeds product ceiling 1600" in n for n in notes)
    assert any("web_concurrency 40 exceeds product ceiling 25" in n for n in notes)


def test_resolve_engagement_and_ceiling_together():
    # the preset's 50, a site 200 and an engagement 180 can never exceed the preset (min), and the
    # guard's own clamp holds an explicit 2000 at the ceiling
    got, notes = resolve_intensity(Intensity(200, 30), Intensity(180, 30))
    assert (got.web_rps, got.web_concurrency) == (50, 10)
    got, notes = resolve_intensity(parse_intensity({"web_rps": 200}, "s", required=True),
                                   parse_intensity({"web_rps": 100, "web_concurrency": 30}, "e",
                                                   required=False))
    assert (got.web_rps, got.web_concurrency) == (100, 10)
    assert any("caps the site" in n for n in notes)


# --- tls_parallel: testssl mass-mode MAX_PARALLEL (plan E) ----------------------------------
from scanengine.intensity import (TLS_PARALLEL_CEILING, TLS_PARALLEL_DEFAULT,  # noqa: E402
                                  tls_parallel_of)


def test_tls_parallel_today_four_scale_eight_ceiling_sixteen():
    assert TLS_PARALLEL_DEFAULT == 4 and TLS_PARALLEL_CEILING == 16
    assert DEFAULT_INTENSITY.tls_parallel is None
    assert tls_parallel_of(DEFAULT_INTENSITY) == 8 and tls_parallel_of(TODAY) == 4
    assert tls_parallel_of(Intensity(50, 10)) == 4      # a hand-built Intensity is `today`


def test_tls_parallel_parses_on_site_and_engagement():
    assert parse_intensity({"tls_parallel": 6}, "site.yml",
                           required=True) == Intensity(tls_parallel=6, preset="scale")
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8, "tls_parallel": 2}, "eng.yml",
                           required=False) == Intensity(40, 8, 2, preset="scale")
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8}, "eng.yml",
                           required=False).tls_parallel is None


@pytest.mark.parametrize("bad", [0, -1, True, False, "4", 2.5, None])
def test_tls_parallel_refuses_non_positive_ints(bad):
    with pytest.raises(ValueError, match="tls_parallel.*positive integer"):
        parse_intensity({"tls_parallel": bad}, "site.yml", required=True)


def test_tls_parallel_site_six_is_six():
    got, notes = resolve_intensity(Intensity(50, 10, 6, preset="scale"))   # scale's 8, lowered
    assert tls_parallel_of(got) == 6 and notes == []


def test_tls_parallel_above_the_ceiling_clamps_to_sixteen_with_a_note():
    got, notes = clamp_to_ceiling(Intensity(50, 10, 20))
    assert got.tls_parallel == 16 and tls_parallel_of(got) == 16
    assert any("tls_parallel 20 exceeds product ceiling 16" in n for n in notes)


def test_tls_parallel_engagement_caps_the_site():
    got, notes = resolve_intensity(Intensity(50, 10, 6), Intensity(50, 10, 2))
    assert got.tls_parallel == 2 and any("tls_parallel 2 caps" in n for n in notes)
    got, notes = resolve_intensity(Intensity(50, 10), Intensity(50, 10, 3))   # site: the preset's 4
    assert got.tls_parallel == 3
    got, notes = resolve_intensity(Intensity(50, 10, 2), Intensity(50, 10, 6))  # never raises
    assert got.tls_parallel == 2 and notes == []
    got, _ = resolve_intensity(Intensity(50, 10), Intensity(50, 10))
    assert got.tls_parallel == 4 and tls_parallel_of(got) == 4


def test_tls_parallel_of_never_exceeds_the_ceiling():
    # the guard's last cap, even for an Intensity built without resolve_intensity
    assert tls_parallel_of(Intensity(50, 10, 99)) == 16
    assert tls_parallel_of(Intensity(50, 10, 1)) == 1


def test_no_note_says_where_a_default_tls_parallel_came_from():
    """NEXT 76: run.json's tls parallel_source says where tls_parallel came from, so
    resolve_intensity never adds a note for a value neither the site nor the engagement set
    (Spark item 9's note had no production caller left after NEXT 55 d)."""
    for site, eng in ((parse_intensity({"preset": "today"}, "s", required=True), None),
                      (Intensity(50, 10), Intensity(40, 10)), (Intensity(50, 10), None),
                      (Intensity(50, 10, 4), None), (Intensity(50, 10), Intensity(50, 10, 2))):
        _, notes = resolve_intensity(site, eng)
        assert [n for n in notes if "tls_parallel" in n and "not set" in n] == [], notes
    with pytest.raises(TypeError):
        resolve_intensity(Intensity(50, 10), note_default=False)        # the switch is gone


def test_item9_the_guards_ceiling_clamp_stays_quiet():
    from scanengine.intensity import clamp_to_ceiling
    assert clamp_to_ceiling(DEFAULT_INTENSITY)[1] == []     # printed on every nuclei call otherwise


# --- port_rate (naabu -rate) and httpx's own caps on the run's web limits (audit 5) ------------
from scanengine.intensity import (HTTPX_RPS_MAX, HTTPX_THREADS_MAX, PORT_RATE_CEILING,  # noqa: E402
                                  PORT_RATE_DEFAULT, httpx_limits, port_rate_of)


def test_port_rate_today_300_scale_1000_ceiling_2000():
    """The rate naabu has always been forced with is the `today` preset; scale raises it."""
    assert PORT_RATE_DEFAULT == 300 and PORT_RATE_CEILING == 2000
    assert DEFAULT_INTENSITY.port_rate is None
    assert port_rate_of(DEFAULT_INTENSITY) == 1000 and port_rate_of(TODAY) == 300


def test_port_rate_parses_on_site_and_engagement():
    assert parse_intensity({"port_rate": 120}, "site.yml",
                           required=True) == Intensity(None, None, None, 120, preset="scale")
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8, "port_rate": 60}, "eng.yml",
                           required=False) == Intensity(40, 8, None, 60, preset="scale")
    assert parse_intensity({"web_rps": 40, "web_concurrency": 8}, "eng.yml",
                           required=False).port_rate is None


@pytest.mark.parametrize("bad", [0, -1, True, False, "300", 2.5, None])
def test_port_rate_refuses_non_positive_ints(bad):
    with pytest.raises(ValueError, match="port_rate.*positive integer"):
        parse_intensity({"port_rate": bad}, "site.yml", required=True)


def test_port_rate_above_the_ceiling_is_clamped_and_noted():
    got, notes = clamp_to_ceiling(Intensity(50, 10, None, 2400))
    assert got.port_rate == 2000 and port_rate_of(got) == 2000
    assert any("port_rate 2400 exceeds product ceiling 2000" in n for n in notes)


def test_port_rate_engagement_caps_the_site_and_never_raises():
    got, notes = resolve_intensity(Intensity(50, 10, None, 200), Intensity(50, 10, None, 100))
    assert got.port_rate == 100
    assert any("port_rate 100 caps the site port_rate 200" in n for n in notes)
    got, notes = resolve_intensity(Intensity(50, 10, None, 100), Intensity(50, 10, None, 200))
    assert got.port_rate == 100 and [n for n in notes if "port_rate" in n] == []
    got, notes = resolve_intensity(Intensity(50, 10), Intensity(50, 10, None, 500))
    assert got.port_rate == 300        # the site sets nothing: the preset's value, uncappable up


def test_port_rate_of_never_exceeds_the_ceiling():
    # the guard's last cap, even for an Intensity built without resolve_intensity
    assert port_rate_of(Intensity(50, 10, None, 9999)) == 2000
    assert port_rate_of(Intensity(50, 10, None, 1)) == 1


def test_httpx_caps_are_the_ones_the_grammar_used_to_force():
    assert HTTPX_RPS_MAX == 50 and HTTPX_THREADS_MAX == 10


@pytest.mark.parametrize("intensity,want", [
    (DEFAULT_INTENSITY, ("50", "10")),          # unchanged from what the grammar forced, even at scale
    (Intensity(80, 20), ("50", "10")),          # a louder site still gets a quiet httpx
    (Intensity(20, 4), ("20", "4")),            # a fragile network: httpx is quieter than before
    (Intensity(2000, 40), ("50", "10"))])       # the product ceiling applies first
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
    (TODAY, (300, 64)),                              # the same 300 pps naabu has always had
    (DEFAULT_INTENSITY, (1000, 64)),                 # scale: the preset's 1,000 pps
    (Intensity(50, 10, None, 100), (100, 64)),       # a site or an approval can only lower it
    (Intensity(50, 10, None, 9999), (2000, 64)),     # and never above the product ceiling
    (Intensity(50, 10, None, 1), (1, 64))])
def test_nmap_limits_are_naabus_port_rate_and_the_hostgroup_bound(intensity, want):
    assert nmap_limits(intensity) == want
    assert nmap_limits(intensity)[0] == port_rate_of(intensity)    # one rate source, not two


# --- scan-speed 6.2: the `scale` preset (default), the `today` opt-down, per-device keys, ceilings ----


def test_default_is_scale_for_site_and_engagement():
    got, _ = resolve_intensity(parse_intensity(None, "site", required=True), None)
    assert (got.web_rps, got.web_device_rps, got.web_devices_parallel, got.preset) == (800, 50, 16, "scale")
    assert (got.port_rate, got.port_device_rate, got.versions_parallel, got.tls_parallel) == (1000, 20, 16, 8)
    assert (got.web_concurrency,) == (10,)
    assert got == SCALE


def test_today_preset_resolves_to_today():     # from the site or from the engagement, either one
    for site, eng in (({"preset": "today"}, None), (None, {"preset": "today"})):
        got, _ = resolve_intensity(parse_intensity(site, "site", required=True),
                                   parse_intensity(eng, "eng", required=False))
        assert (got.web_rps, got.port_rate, got.tls_parallel, got.preset) == (50, 300, 4, "today")
        assert slots_of(got, "nuclei") == slots_of(got, "nmap") == slots_of(got, "naabu") == 1
        assert slots_of(got, "testssl") == 1          # S1: one testssl-mass call at a time
        assert got == TODAY


def test_today_values_are_ruling_r1():
    assert TODAY == Intensity(50, 10, 4, 300, 50, 1, 300, 1, fragile_devices_parallel=8, preset="today")


def test_engagement_today_beats_site_scale():   # lower wins: an engagement can always slow a site down
    got, notes = resolve_intensity(parse_intensity({"preset": "scale"}, "site", required=True),
                                   parse_intensity({"preset": "today"}, "eng", required=False))
    assert got.preset == "today" and got.web_rps == 50
    assert any("preset today" in n for n in notes)


def test_explicit_lower_value_caps_scale():
    eng = parse_intensity({"web_rps": 200, "web_concurrency": 10}, "eng", required=False)
    got, _ = resolve_intensity(parse_intensity({"port_rate": 500}, "site", required=True), eng)
    assert (got.web_rps, got.port_rate) == (200, 500)


def test_explicit_value_above_the_preset_does_not_raise_it():
    got, _ = resolve_intensity(parse_intensity({"web_rps": 5000, "port_rate": 5000}, "site", required=True))
    assert (got.web_rps, got.port_rate) == (800, 1000)


def test_engagement_preset_may_stand_alone_and_without_it_both_web_keys_are_required():
    assert parse_intensity({"preset": "scale"}, "eng", required=False).web_rps is None
    with pytest.raises(ValueError, match="web_concurrency"):
        parse_intensity({"web_rps": 40}, "eng", required=False)


def test_new_keys_parse_and_refuse_bad_values():
    got = parse_intensity({"web_device_rps": 20, "web_devices_parallel": 4, "port_device_rate": 10,
                           "versions_parallel": 2}, "site", required=True)
    assert (got.web_device_rps, got.web_devices_parallel, got.port_device_rate,
            got.versions_parallel) == (20, 4, 10, 2)
    for key in ("web_device_rps", "web_devices_parallel", "port_device_rate", "versions_parallel"):
        with pytest.raises(ValueError, match=f"{key}.*positive integer"):
            parse_intensity({key: 0}, "site", required=True)


@pytest.mark.parametrize("key", list(CEILINGS))
def test_ceilings_clamp_with_note(key):
    # an explicit value above the ceiling (the guard's clamp; resolve_intensity can never exceed
    # the preset, which is under every ceiling) comes out at the ceiling, and the note names the key
    got, notes = clamp_to_ceiling(Intensity(**{key: CEILINGS[key] + 1}, preset="scale"))
    assert getattr(got, key) == CEILINGS[key]
    assert any(n.startswith(f"{key} {CEILINGS[key] + 1} exceeds product ceiling") for n in notes)


def test_ceilings_are_the_design_table_and_cover_every_key():
    assert CEILINGS == {"web_rps": 1600, "web_device_rps": 150, "web_concurrency": 25,
                        "web_devices_parallel": 32, "port_rate": 2000, "port_device_rate": 300,
                        "versions_parallel": 32, "tls_parallel": 16, "fragile_devices_parallel": 16}
    assert set(CEILINGS) == set(KEYS)
    for preset in (TODAY, SCALE):
        assert all(getattr(preset, k) <= CEILINGS[k] for k in KEYS)


def test_unknown_preset_refused():
    with pytest.raises(ValueError, match="fast"):
        parse_intensity({"preset": "fast"}, "site", required=True)


def test_slots_of_families_and_unknown_family():
    assert [slots_of(SCALE, f) for f in ("nuclei", "nmap", "testssl", "naabu")] == [16, 16, 1, 1]
    with pytest.raises(ValueError, match="family"):
        slots_of(SCALE, "httpx")


def test_httpx_is_not_made_louder_by_scale():
    assert httpx_limits(SCALE) == (50, 10)


def test_tls_parallel_source_names_the_scale_preset():
    assert tls_parallel_source(DEFAULT_INTENSITY) == "scale preset"
    assert tls_parallel_source(parse_intensity({"preset": "today"}, "s", required=True)) == "default"
    assert tls_parallel_source(parse_intensity({"tls_parallel": 3}, "s", required=True)) == "site"
    eng = parse_intensity({"preset": "scale", "tls_parallel": 2}, "e", required=False)
    assert tls_parallel_source(DEFAULT_INTENSITY, eng) == "engagement cap"


def test_today_rates_unchanged():
    assert nuclei_rl(TODAY) == 50
    for hosts in (15, 75, 300):
        assert naabu_rate(TODAY, hosts) == 300
        assert nmap_max_rate(TODAY, hosts) == 300
    # an explicit lower value under today still wins; a higher one never beats today's caps
    assert nuclei_rl(Intensity(20, 4)) == 20 and naabu_rate(Intensity(port_rate=100), 1) == 100
    assert nuclei_rl(Intensity(80, 20)) == 50 and naabu_rate(Intensity(port_rate=2400), 1) == 300


def test_today_per_device_caps_are_honoured():
    t = resolve_intensity(parse_intensity({"preset": "today", "port_device_rate": 5}, "s",
                                          required=True))[0]
    assert naabu_rate(t, 1) == 5 and nmap_max_rate(t, 1) == 5
    t = resolve_intensity(parse_intensity({"preset": "today", "web_device_rps": 10}, "s",
                                          required=True))[0]
    assert nuclei_rl(t) == 10


def test_scale_rates():
    assert nuclei_rl(SCALE) == 50                      # min(50, 800 // 16)
    assert naabu_rate(SCALE, 75) == 1000               # min(1000, 20 * 75)
    assert naabu_rate(SCALE, 1) == 20
    assert nmap_max_rate(SCALE, 1) == 20
    assert nmap_max_rate(SCALE, 200) == 62             # min(1000 // 16, 20 * 200)


def test_rates_are_at_least_one():
    low = Intensity(5, 10, 8, 3, 50, 16, 20, 16, preset="scale")
    assert nuclei_rl(low) == 1 and nmap_max_rate(low, 1) == 1 and naabu_rate(low, 0) >= 1


# --- NMAP-1: a lone nmap call (it holds every nmap slot) gets the whole port_rate ---------------
from scanengine.intensity import nmap_lone_rate    # noqa: E402


def test_nmap_lone_rate_under_today_is_todays_value():
    for hosts in (1, 15, 75, 256):
        assert nmap_lone_rate(TODAY, hosts) == 300 == nmap_max_rate(TODAY, hosts)


def test_nmap_lone_rate_under_scale():
    assert nmap_lone_rate(SCALE, 256) == 300           # min(1000, 20 * 64, ceiling 300): M2
    assert nmap_lone_rate(SCALE, 10) == 200            # min(1000, 20 * 10)
    assert nmap_lone_rate(SCALE, 1) == 20
    assert nmap_lone_rate(SCALE, 0) == 20              # no host counts as one


def test_nmap_lone_rate_is_clamped_and_lowered():
    loud = Intensity(port_rate=9999, port_device_rate=300, preset="scale")
    assert nmap_lone_rate(loud, 256) == CEILINGS["port_device_rate"]   # 300 (M2), never 9999
    low = resolve_intensity(parse_intensity({"port_rate": 100}, "s", required=True))[0]
    assert nmap_lone_rate(low, 256) == 100             # a lower site value wins
    assert nmap_lone_rate(Intensity(5, 10, 8, 3, 50, 16, 20, 16, preset="scale"), 256) == 3


# --- R19: nmap's --max-rate is shared by one hostgroup (NMAP_HOSTGROUP_MAX hosts at a time) -----


@pytest.mark.parametrize("preset,hosts,shared,lone", [
    (TODAY, 1, 300, 300), (TODAY, 64, 300, 300), (TODAY, 65, 300, 300), (TODAY, 256, 300, 300),
    (SCALE, 1, 20, 20), (SCALE, 64, 62, 300), (SCALE, 65, 62, 300), (SCALE, 256, 62, 300)])
def test_nmap_rates_of_the_presets_under_the_group_cap_and_m2(preset, hosts, shared, lone):
    """The values each preset gave at 4d2b165 (300 x 64 >= 300 and 20 x 64 >= 1000), except the
    scale lone rate: final review M2 caps every nmap call at the 300 pps per-device ceiling."""
    assert (nmap_max_rate(preset, hosts), nmap_lone_rate(preset, hosts)) == (shared, lone)


def test_nmap_per_device_cap_counts_the_hostgroup_not_the_call():
    low = resolve_intensity(parse_intensity({"port_device_rate": 5}, "s", required=True))[0]
    assert NMAP_HOSTGROUP_MAX == 64
    assert nmap_lone_rate(low, 200) == 300             # 5 x 64 = 320, capped at 300 (M2)
    assert nmap_lone_rate(low, 64) == 300 and nmap_lone_rate(low, 10) == 50
    assert nmap_lone_rate(low, 50) == 250              # the hostgroup count below the cap
    one = Intensity(port_rate=2000, port_device_rate=1, preset="scale")
    assert nmap_max_rate(one, 200) == 64               # min(2000 // 16, 1 x 64), not 125
    assert naabu_rate(low, 200) == 1000                # naabu has no hostgroup: min(1000, 5 x 200)


def test_nmap_no_host_counts_as_one_device():
    low = resolve_intensity(parse_intensity({"port_device_rate": 5}, "s", required=True))[0]
    assert nmap_lone_rate(low, 0) == 5 and nmap_max_rate(low, 0) == 5


# --- final review 23 Nov: M1 (slots never outnumber the rate), M2 (lone nmap peak), S1 (testssl) ---
from hypothesis import HealthCheck, given, settings          # noqa: E402
from hypothesis import strategies as st                       # noqa: E402

from scanengine.intensity import PRESETS      # noqa: E402

_maybe = lambda hi: st.one_of(st.none(), st.integers(1, hi))  # noqa: E731
INTENSITIES = st.builds(
    Intensity, web_rps=_maybe(2000), web_concurrency=_maybe(40), tls_parallel=_maybe(20),
    port_rate=_maybe(2500), web_device_rps=_maybe(200), web_devices_parallel=_maybe(40),
    port_device_rate=_maybe(400), versions_parallel=_maybe(40), preset=st.sampled_from(PRESETS))


@settings(max_examples=300, deadline=None, database=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(INTENSITIES, st.integers(1, 1100))
def test_property_slots_times_rate_never_above_the_scan_wide_rate(intensity, hosts):
    """M1: whatever a site or an approval sets, the guard's own functions never let the calls of
    one family add up above the approved scan-wide rate (nothing louder than approved, spec 7.2)."""
    capped, _ = clamp_to_ceiling(intensity)
    nuclei_slots, nmap_slots = slots_of(intensity, "nuclei"), slots_of(intensity, "nmap")
    assert nuclei_slots >= 1 and nmap_slots >= 1
    assert nuclei_slots * nuclei_rl(intensity) <= capped.web_rps
    assert nuclei_rl(intensity) <= capped.web_device_rps
    assert nmap_slots * nmap_max_rate(intensity, hosts) <= capped.port_rate
    assert nmap_lone_rate(intensity, hosts) <= capped.port_rate
    # M2: no nmap call, lone or shared, is louder than main's per-call peak (the 300 pps ceiling)
    assert nmap_lone_rate(intensity, hosts) <= CEILINGS["port_device_rate"]
    assert nmap_max_rate(intensity, hosts) <= CEILINGS["port_device_rate"]
    assert slots_of(intensity, "testssl") == 1 and slots_of(intensity, "naabu") == 1   # S1


def test_m1_a_low_web_rps_under_scale_is_never_louder_than_approved():
    low = Intensity(web_rps=10, preset="scale")           # the final review's case: was 16 x 1
    assert slots_of(low, "nuclei") == 10 and nuclei_rl(low) == 1
    low = Intensity(port_rate=5, preset="scale")
    assert slots_of(low, "nmap") == 5 and nmap_max_rate(low, 1) == 1
    # the presets themselves are unchanged
    assert (slots_of(SCALE, "nuclei"), slots_of(SCALE, "nmap")) == (16, 16)
    assert (nuclei_rl(SCALE), nmap_max_rate(SCALE, 64)) == (50, 62)


def test_m2_a_lone_nmap_call_peaks_at_main_s_300():
    assert nmap_lone_rate(SCALE, 64) == 300 and nmap_lone_rate(SCALE, 1000) == 300   # was 1000
    assert nmap_lone_rate(SCALE, 1) == 20 and nmap_lone_rate(SCALE, 10) == 200
    assert nmap_lone_rate(TODAY, 64) == 300 and nmap_max_rate(TODAY, 64) == 300     # today unchanged


def test_fragile_devices_parallel_is_a_key_with_the_spec_default_and_ceiling():
    """NEXT 343 T8 review r0 nit 1 (spec v6 §2.5): `fragile_devices_parallel` is a real intensity key (default 8,
    ceiling 16), lower-only like every other key, so a site can quiet the fragile stage and never louder than the preset."""
    assert "fragile_devices_parallel" in KEYS and CEILINGS["fragile_devices_parallel"] == 16
    assert (TODAY.fragile_devices_parallel, SCALE.fragile_devices_parallel) == (8, 8)
    assert resolve_intensity(parse_intensity(None, "site.yml", required=True))[0].fragile_devices_parallel == 8
    quiet = parse_intensity({"preset": "scale", "fragile_devices_parallel": 3}, "site.yml", required=True)
    got, notes = resolve_intensity(quiet)
    assert got.fragile_devices_parallel == 3 and notes == []
    loud = parse_intensity({"preset": "scale", "fragile_devices_parallel": 40}, "site.yml", required=True)
    assert resolve_intensity(loud)[0].fragile_devices_parallel == 8      # min with the preset: never louder
    capped, notes = clamp_to_ceiling(Intensity(fragile_devices_parallel=40, preset="scale"))
    assert capped.fragile_devices_parallel == 16 and any("exceeds product ceiling 16" in n for n in notes)
