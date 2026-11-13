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
    assert got == DEFAULT_INTENSITY and notes == []


def test_resolve_min_of_site_and_engagement():
    site, eng = Intensity(80, 20), Intensity(40, 25)
    got, notes = resolve_intensity(site, eng)
    assert got == Intensity(40, 20)
    assert any("caps the site" in n for n in notes)


def test_resolve_engagement_higher_than_site_does_not_raise():
    got, notes = resolve_intensity(Intensity(40, 8), Intensity(80, 20))
    assert got == Intensity(40, 8)
    assert notes == []   # min() keeps the site; no cap message, no ceiling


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
