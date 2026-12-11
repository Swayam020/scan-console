"""NEXT 343 T9 (spec v6 §4, §5.3, I14, I18; v6.1 A.7-A.8; plan next343-remaining-plan-4d task A): the fragile-tier settings
and the CLI's TierSources build path. RED tests, written before the code.

The API these tests expect:
- site.yml keys `fragile_mode` (slow-deep | light-only | leave-alone), `fragile_deep` (a list of IPv4 networks inside
  scope.allow), `fragile_ot_light` (the word true or false), `fragile_budget_minutes` (a plain whole number,
  FRAGILE_BUDGET_MIN..MAX). `Site.fragile` is a `site.FragileSettings` (mode, deep, ot_light, budget_minutes, error).
  Every default is the cautious one (brief T9): mode leave-alone, no networks, ot_light off, budget 5. A key that does not
  read (or an unknown `fragile*` key) fails closed: the site still loads, `error` says why, and the settings are the
  cautious ones, so the CLI gives the guard no tier sources.
- engagement keys `fragile_mode` (a cap), `fragile_deep` (`none` or networks: narrows), `fragile_ot_light` (false only:
  an engagement can drop it, never add it); each hashed only when present (an approval without one hashes as before).
- `engagement.fragile_settings(site_settings, eng, cli_mode)`: the most cautious mode of the three; the engagement only
  drops or narrows; anything it cannot read is leave-alone with an error.
- `cli.tier_sources_for(settings, profile, site)`: None for leave-alone or an error, else the guard's TierSources (the
  product rules.yml alone, oui.DEFAULT_OUI, the profile, the site's extra ports, the mode, the networks, ot_light).
- `scan run --fragile MODE`: hidden (no help line) until T11, shown since; lowers only. One audit line (tool tierplan, result
  SETTINGS) records what the run resolved.
Synthetic addresses only (192.0.2.x, example.com); several vendors are T7a's fixtures, not this file's (no device here)."""
import argparse
import ast
import dataclasses
import ipaddress
import itertools
import json
import time
from pathlib import Path

import pytest
import yaml

from scanengine import cli, engagement, guard as guardmod, oui
from scanengine.engagement import EngagementError, _engagement, engagement_checksum
from scanengine.guard import TierSources
from scanengine.site import load_site
from test_engagement import base_doc, site as eng_site  # noqa: F401  (fixture)
from test_site import make_site, site_config
import test_cli as tc
from test_cli import approve, audit_lines, run_args, stub_pipeline, use_site

from scanengine import site as sitemod

Net = ipaddress.IPv4Network
SLOW, LIGHT, ALONE = "slow-deep", "light-only", "leave-alone"


def _site(tmp_path, text: str = ""):
    """A test_site site (scope.allow 192.0.2.0/24, deny .1, fragile .50) whose site.yml ends with `text`, as written."""
    d = make_site(tmp_path, config=site_config())
    if text:
        (d / "site.yml").write_text((d / "site.yml").read_text() + text)
    return load_site("lab", root=tmp_path)


def _cautious(fs):
    return (fs.mode, fs.deep, fs.ot_light, fs.budget_minutes) == (ALONE, (), False, sitemod.FRAGILE_BUDGET_DEFAULT)


# --- the site keys: defaults ----------------------------------------------------------------------------------------------

def test_defaults_are_the_cautious_ones():
    assert sitemod.FRAGILE_MODE_DEFAULT == ALONE
    assert sitemod.FRAGILE_BUDGET_DEFAULT == 5                       # spec v6 §5.3, Ruling 2
    fs = sitemod.FragileSettings()
    assert _cautious(fs) and fs.error is None


def test_a_site_with_no_fragile_keys_gets_the_defaults(tmp_path):
    fs = _site(tmp_path).fragile
    assert _cautious(fs) and fs.error is None


def test_a_site_made_by_onboarding_gets_the_defaults(tmp_path):
    """I14: onboarding writes no fragile keys."""
    from scanengine import onboarding
    text = onboarding.site_yml_text(onboarding.SiteDraft(name="lab", display_name="Lab Org", timezone="UTC",
                                                          siem_type="none", siem_host=None, credential_file=None,
                                                          nuclei_templates="~/nuclei-templates", report_org=None,
                                                          report_footer=None))
    assert "fragile" not in text
    d = make_site(tmp_path)
    (d / "site.yml").write_text(text)
    fs = load_site("lab", root=tmp_path).fragile
    assert _cautious(fs) and fs.error is None


def test_the_site_modes_are_the_guards():
    assert sitemod.FRAGILE_MODES == guardmod.MODES == (SLOW, LIGHT, ALONE)


def test_null_keys_read_as_absent(tmp_path):
    fs = _site(tmp_path, "fragile_mode:\nfragile_deep:\nfragile_ot_light:\nfragile_budget_minutes:\n").fragile
    assert _cautious(fs) and fs.error is None


# --- the site keys: what loads ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", [SLOW, LIGHT, ALONE])
def test_each_mode_loads(tmp_path, mode):
    fs = _site(tmp_path, f"fragile_mode: {mode}  # a comment\n").fragile
    assert fs.mode == mode and fs.error is None


@pytest.mark.parametrize("word, on", [("true", True), ("false", False)])
def test_ot_light_is_the_word_true_or_false(tmp_path, word, on):
    fs = _site(tmp_path, f"fragile_ot_light: {word}\n").fragile
    assert fs.ot_light is on and fs.error is None


@pytest.mark.parametrize("n", [1, 5, 15])
def test_the_budget_loads_in_bounds(tmp_path, n):
    assert (sitemod.FRAGILE_BUDGET_MIN, sitemod.FRAGILE_BUDGET_MAX) == (1, 15)
    fs = _site(tmp_path, f"fragile_budget_minutes: {n}\n").fragile
    assert fs.budget_minutes == n and fs.error is None


def test_fragile_deep_loads_as_sorted_unique_ipv4_networks(tmp_path):
    fs = _site(tmp_path, "fragile_deep:\n- 192.0.2.64/27\n- 192.0.2.8/29\n- 192.0.2.64/27\n").fragile
    assert fs.error is None
    assert fs.deep == (Net("192.0.2.8/29"), Net("192.0.2.64/27"))
    assert all(type(n) is Net for n in fs.deep)                    # the guard keeps only exact Net (guard.py tier build)


def test_a_full_setting_loads_whole(tmp_path):
    fs = _site(tmp_path, "fragile_mode: slow-deep\nfragile_deep: [192.0.2.0/28]\nfragile_ot_light: true\n"
                         "fragile_budget_minutes: 3\n").fragile
    assert (fs.mode, fs.deep, fs.ot_light, fs.budget_minutes, fs.error) == (
        SLOW, (Net("192.0.2.0/28"),), True, 3, None)


# --- the site keys: every refusal path fails closed (the site loads; the settings are the cautious ones) ---------------------

BAD_SITE = {
    "mode-unknown-word": "fragile_mode: deep\n",
    "mode-case": "fragile_mode: Slow-Deep\n",
    "mode-bool": "fragile_mode: true\n",
    "mode-number": "fragile_mode: 1\n",
    "mode-list": "fragile_mode: [slow-deep]\n",
    "mode-quoted": 'fragile_mode: "slow-deep"\n',
    "mode-two-lines": "fragile_mode: leave-alone\nfragile_mode: slow-deep\n",
    "mode-two-lines-null": "fragile_mode:\nfragile_mode:\n",
    "ot-yes": "fragile_ot_light: yes\n",
    "ot-on": "fragile_ot_light: on\n",
    "ot-number": "fragile_ot_light: 1\n",
    "ot-string": 'fragile_ot_light: "true"\n',
    "ot-two-lines": "fragile_ot_light: false\nfragile_ot_light: true\n",
    "budget-zero": "fragile_budget_minutes: 0\n",
    "budget-over": "fragile_budget_minutes: 16\n",
    "budget-negative": "fragile_budget_minutes: -5\n",
    "budget-bool": "fragile_budget_minutes: true\n",
    "budget-float": "fragile_budget_minutes: 5.0\n",
    "budget-string": 'fragile_budget_minutes: "5"\n',
    "budget-leading-zero": "fragile_budget_minutes: 05\n",
    "budget-two-lines": "fragile_budget_minutes: 5\nfragile_budget_minutes: 5\n",
    "deep-a-string": "fragile_deep: 192.0.2.0/28\n",
    "deep-word-none": "fragile_deep: none\n",
    "deep-empty-list": "fragile_deep: []\n",
    "deep-number": "fragile_deep: [5]\n",
    "deep-host-bits": "fragile_deep: [192.0.2.1/28]\n",
    "deep-ipv6": "fragile_deep: ['2001:db8::/64']\n",
    "deep-garbage": "fragile_deep: [not-a-network]\n",
    "deep-outside-allow": "fragile_deep: [198.51.100.0/24]\n",
    "deep-wider-than-allow": "fragile_deep: [192.0.0.0/16]\n",
    "deep-mapping": "fragile_deep: {a: 192.0.2.0/28}\n",
    "deep-two-lines": "fragile_deep: [192.0.2.0/28]\nfragile_deep: [192.0.2.0/28]\n",
    "deep-too-many": "fragile_deep:\n" + "".join(f"- 192.0.2.{i}/32\n" for i in range(2, 2 + 65)),
    "unknown-fragile-key": "fragile_mod: slow-deep\n",
    "fragile-tiers-key": "fragile_tiers: {}\n",
    "merge-key-adds-a-value": "<<: {fragile_ot_light: true}\n",
    "merge-key-adds-a-mode": "<<: {fragile_mode: slow-deep}\n",
    "merge-key-adds-a-budget": "<<: {fragile_budget_minutes: 15}\n",
    "merge-key-adds-networks": "<<: {fragile_deep: [192.0.2.0/28]}\n",
    "deep-space-before-colon": "fragile_deep : [192.0.2.0/28]\n",
    "deep-bare-address": "fragile_deep: [192.0.2.5]\n",
    "deep-leading-zero": "fragile_deep: [192.0.2.08/29]\n",
}


@pytest.mark.parametrize("text", list(BAD_SITE.values()), ids=list(BAD_SITE))
def test_a_setting_that_does_not_read_fails_closed_and_the_site_still_loads(tmp_path, text):
    # with every other fragile key set to its least cautious value, so a refusal visibly drops them all
    good = {"fragile_mode": "fragile_mode: slow-deep\n", "fragile_ot_light": "fragile_ot_light: true\n",
            "fragile_budget_minutes": "fragile_budget_minutes: 15\n", "fragile_deep": "fragile_deep: [192.0.2.0/28]\n"}
    head = "".join(line for key, line in good.items() if key not in text)
    fs = _site(tmp_path, head + text).fragile
    assert fs.error and "site.yml" in fs.error, fs
    assert _cautious(fs), fs


def test_anything_the_parse_did_not_expect_fails_closed(tmp_path, monkeypatch):
    def boom(*a):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(sitemod, "_fragile_deep", boom)
    fs = _site(tmp_path, "fragile_mode: slow-deep\nfragile_deep: [192.0.2.0/28]\n").fragile
    assert fs.error and "RuntimeError" in fs.error and _cautious(fs)


def test_the_error_names_the_key(tmp_path):
    assert "fragile_budget_minutes" in _site(tmp_path, "fragile_budget_minutes: 99\n").fragile.error
    assert "fragile_mod" in _site(tmp_path / "b", "fragile_mod: x\n").fragile.error


def test_the_cap_on_networks_is_64(tmp_path):
    assert sitemod.FRAGILE_DEEP_MAX == 64
    fs = _site(tmp_path, "fragile_deep:\n" + "".join(f"- 192.0.2.{i}/32\n" for i in range(2, 2 + 64))).fragile
    assert fs.error is None and len(fs.deep) == 64


# --- the engagement keys ----------------------------------------------------------------------------------------------------

def _eng(site, **keys):
    doc = base_doc(site) | keys
    return _engagement("x.yml", doc["id"], site.name, doc)


def test_an_engagement_without_fragile_keys_says_nothing_and_hashes_as_before(eng_site):
    e = _eng(eng_site)
    assert (e.fragile_mode, e.fragile_deep, e.fragile_ot_light) == (None, None, None)
    plain = dataclasses.replace(e)
    assert engagement_checksum(plain) == engagement_checksum(e)
    # the payload names no fragile key at all: an approval written before T9 keeps its checksum
    assert engagement_checksum(e) == engagement_checksum(_engagement("y", e.id, eng_site.name, base_doc(eng_site)))


@pytest.mark.parametrize("mode", [SLOW, LIGHT, ALONE])
def test_an_engagement_mode_loads(eng_site, mode):
    assert _eng(eng_site, fragile_mode=mode).fragile_mode == mode


@pytest.mark.parametrize("value", ["deep", "Leave-Alone", True, 1, None, [ALONE]],
                         ids=["word", "case", "bool", "number", "null", "list"])
def test_an_engagement_mode_that_does_not_read_is_refused(eng_site, value):
    with pytest.raises(EngagementError, match="fragile_mode"):
        _eng(eng_site, fragile_mode=value)


def test_an_engagement_can_drop_ot_light(eng_site):
    assert _eng(eng_site, fragile_ot_light=False).fragile_ot_light is False


@pytest.mark.parametrize("value", [True, "false", 0, None],
                         ids=["true-would-add", "string", "number", "null"])
def test_an_engagement_ot_light_other_than_false_is_refused(eng_site, value):
    with pytest.raises(EngagementError, match="fragile_ot_light"):
        _eng(eng_site, fragile_ot_light=value)


def test_an_engagement_deep_none_drops_and_a_list_narrows(eng_site):
    assert _eng(eng_site, fragile_deep="none").fragile_deep == ()
    assert _eng(eng_site, fragile_deep=["192.0.2.16/28", "192.0.2.0/28", "192.0.2.16/28"]).fragile_deep == (
        "192.0.2.0/28", "192.0.2.16/28")


@pytest.mark.parametrize("value", [[], "192.0.2.0/28", ["192.0.2.1/28"], ["2001:db8::/64"], [5], ["x"], None, "None",
                                   {"a": "192.0.2.0/28"}, [f"192.0.2.{i}/32" for i in range(65)]],
                         ids=["empty", "string", "host-bits", "ipv6", "number", "garbage", "null", "None-word-case",
                              "mapping", "too-many"])
def test_an_engagement_deep_that_does_not_read_is_refused(eng_site, value):
    with pytest.raises(EngagementError, match="fragile_deep"):
        _eng(eng_site, fragile_deep=value)


@pytest.mark.parametrize("key, a, b", [("fragile_mode", LIGHT, ALONE), ("fragile_deep", "none", ["192.0.2.0/28"]),
                                       ("fragile_ot_light", False, None)])
def test_the_checksum_covers_each_fragile_key(eng_site, key, a, b):
    plain = engagement_checksum(_eng(eng_site))
    with_a = engagement_checksum(_eng(eng_site, **{key: a}))
    assert with_a != plain
    if b is not None:
        assert engagement_checksum(_eng(eng_site, **{key: b})) not in (plain, with_a)


def test_a_written_engagement_with_fragile_keys_loads_and_an_edit_is_refused(eng_site):
    from test_engagement import write_doc
    doc = base_doc(eng_site) | {"fragile_mode": LIGHT, "fragile_deep": "none", "fragile_ot_light": False}
    f = write_doc(eng_site, doc)
    e = engagement.load_engagement(eng_site, doc["id"])
    assert (e.fragile_mode, e.fragile_deep, e.fragile_ot_light) == (LIGHT, (), False)
    f.write_text(f.read_text().replace("light-only", "slow-deep"))
    with pytest.raises(EngagementError, match="edited after approval"):
        engagement.load_engagement(eng_site, doc["id"])


# --- the effective settings ---------------------------------------------------------------------------------------------------

def _fs(mode=SLOW, deep=(), ot=True, budget=5, error=None):
    return sitemod.FragileSettings(mode=mode, deep=tuple(Net(n) for n in deep), ot_light=ot, budget_minutes=budget,
                                   error=error)


def _e(eng_site, **keys):
    return _eng(eng_site, **keys)


@pytest.mark.parametrize("s, e, c", list(itertools.product((SLOW, LIGHT, ALONE), (None, SLOW, LIGHT, ALONE),
                                                              (None, SLOW, LIGHT, ALONE))))
def test_the_mode_is_the_most_cautious_of_site_engagement_and_cli(eng_site, s, e, c):
    eng = _e(eng_site) if e is None else _e(eng_site, fragile_mode=e)
    got = engagement.fragile_settings(_fs(mode=s), eng, c)
    said = [m for m in (s, e, c) if m is not None]
    assert got.mode == max(said, key=sitemod.FRAGILE_MODES.index)
    assert sitemod.FRAGILE_MODES.index(got.mode) >= sitemod.FRAGILE_MODES.index(s)      # never above the site
    if e is not None:
        assert sitemod.FRAGILE_MODES.index(got.mode) >= sitemod.FRAGILE_MODES.index(e)  # never above the engagement
    assert got.error is None


def test_a_free_run_takes_the_sites_settings(eng_site):
    site_fs = _fs(mode=LIGHT, deep=["192.0.2.0/28"], ot=True, budget=4)
    got = engagement.fragile_settings(site_fs, None, None)
    assert (got.mode, got.deep, got.ot_light, got.budget_minutes, got.error) == (
        LIGHT, (Net("192.0.2.0/28"),), True, 4, None)


@pytest.mark.parametrize("cli_mode", ["deep", "", True, 1, ["slow-deep"], "Slow-Deep"],
                         ids=["word", "empty", "bool", "number", "list", "case"])
def test_a_cli_mode_that_does_not_read_fails_closed(cli_mode):
    got = engagement.fragile_settings(_fs(), None, cli_mode)
    assert got.mode == ALONE and got.error and "cli" in got.error.lower()


def test_a_site_error_stays_an_error_whatever_the_engagement_and_cli_say(eng_site):
    bad = sitemod.FragileSettings(error="site.yml: fragile_mode must be ...")
    got = engagement.fragile_settings(bad, _e(eng_site, fragile_mode=SLOW), SLOW)
    assert got.mode == ALONE and got.error == bad.error and _cautious(got)


def test_anything_the_resolver_did_not_expect_fails_closed(monkeypatch):
    def boom(*a):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(engagement, "_fragile_settings", boom)
    got = engagement.fragile_settings(_fs(), None, None)
    assert got.error and "RuntimeError" in got.error and _cautious(got)


@pytest.mark.parametrize("mode", ["deep", True], ids=["word", "bool"])
def test_an_engagement_mode_forged_past_the_loader_fails_closed(eng_site, mode):
    eng = dataclasses.replace(_e(eng_site), fragile_mode=mode)
    got = engagement.fragile_settings(_fs(), eng, None)
    assert got.error and "engagement" in got.error and _cautious(got)


@pytest.mark.parametrize("budget", [0, 16, True, "5", 5.0], ids=["zero", "over", "bool", "string", "float"])
def test_a_site_budget_forged_out_of_bounds_fails_closed(budget):
    got = engagement.fragile_settings(dataclasses.replace(_fs(), budget_minutes=budget), None, None)
    assert got.error and "budget" in got.error and _cautious(got)


@pytest.mark.parametrize("deep", [["192.0.2.0/28"], ("192.0.2.0/28",), (ipaddress.IPv6Network("2001:db8::/64"),)],
                         ids=["list", "strings", "ipv6"])
def test_a_site_deep_forged_past_the_loader_fails_closed(deep):
    got = engagement.fragile_settings(dataclasses.replace(_fs(), deep=deep), None, None)
    assert got.error and "fragile_deep" in got.error and _cautious(got)


@pytest.mark.parametrize("deep", [["192.0.2.0/28"], ("192.0.2.1/28",), (Net("192.0.2.0/28"),), ("x",)],
                         ids=["list", "host-bits", "net-object", "garbage"])
def test_an_engagement_deep_forged_past_the_loader_fails_closed(eng_site, deep):
    eng = dataclasses.replace(_e(eng_site), fragile_deep=deep)
    got = engagement.fragile_settings(_fs(deep=["192.0.2.0/24"]), eng, None)
    assert got.error and "engagement" in got.error and _cautious(got)


def test_a_site_settings_object_of_another_type_fails_closed():
    got = engagement.fragile_settings({"mode": SLOW}, None, None)
    assert got.mode == ALONE and got.error


@pytest.mark.parametrize("mode", ["deep", None, 3])
def test_a_site_mode_out_of_the_list_fails_closed(mode):
    got = engagement.fragile_settings(dataclasses.replace(_fs(), mode=mode), None, None)
    assert got.mode == ALONE and got.error


def test_the_engagement_drops_ot_light_and_never_adds_it(eng_site):
    assert engagement.fragile_settings(_fs(ot=True), _e(eng_site), None).ot_light is True        # silent: the site's
    assert engagement.fragile_settings(_fs(ot=True), _e(eng_site, fragile_ot_light=False), None).ot_light is False
    assert engagement.fragile_settings(_fs(ot=False), _e(eng_site), None).ot_light is False
    forged = dataclasses.replace(_e(eng_site), fragile_ot_light=True)        # past the loader: still never adds
    assert engagement.fragile_settings(_fs(ot=False), forged, None).ot_light is False
    assert engagement.fragile_settings(_fs(ot=True), forged, None).ot_light is False      # naming the key at all drops it


@pytest.mark.parametrize("site_nets, eng_nets, want", [
    (["192.0.2.0/24"], None, ["192.0.2.0/24"]),                              # silent: the site's
    (["192.0.2.0/24"], (), []),                                              # none: dropped
    (["192.0.2.0/24"], ("192.0.2.16/28",), ["192.0.2.16/28"]),              # narrower: the engagement's
    (["192.0.2.16/28"], ("192.0.2.0/24",), ["192.0.2.16/28"]),              # wider: never past the site's
    (["192.0.2.16/28"], ("192.0.2.64/28",), []),                             # disjoint: nothing added
    (["192.0.2.0/28", "192.0.2.64/26"], ("192.0.2.0/25",), ["192.0.2.0/28", "192.0.2.64/26"]),
    ([], ("192.0.2.0/24",), []),                                             # a site with none: the engagement adds none
], ids=["silent", "none", "narrower", "wider", "disjoint", "two-sites-one-wide", "site-none"])
def test_the_engagement_narrows_fragile_deep_and_never_adds(eng_site, site_nets, eng_nets, want):
    eng = dataclasses.replace(_e(eng_site), fragile_deep=eng_nets)
    got = engagement.fragile_settings(_fs(deep=site_nets), eng, None)
    assert got.deep == tuple(Net(n) for n in want)
    site_set = [Net(n) for n in site_nets]
    assert all(any(n.subnet_of(s) for s in site_set) for n in got.deep)      # every address was the site's


def test_the_engagement_never_changes_the_budget(eng_site):
    assert engagement.fragile_settings(_fs(budget=3), _e(eng_site, fragile_mode=LIGHT), None).budget_minutes == 3


def test_the_record_says_who_said_what(eng_site):
    got = engagement.fragile_settings(_fs(mode=SLOW), _e(eng_site, fragile_mode=LIGHT), ALONE)
    rec = got.record()
    assert json.loads(json.dumps(rec)) == rec
    assert rec["mode"] == ALONE and rec["said"] == {"site": SLOW, "engagement": LIGHT, "cli": ALONE}
    assert set(rec) == {"mode", "said", "fragile_deep", "fragile_ot_light", "fragile_budget_minutes", "error"}


# --- the TierSources build path -------------------------------------------------------------------------------------------------

PROFILE = {"stages": ["discover", "ports"], "ports": "top-100"}


class _SiteStub:
    def __init__(self, extra=(8443,)):
        self._extra = tuple(extra)

    def ports_extra(self):
        return self._extra


@pytest.mark.parametrize("make", [lambda: sitemod.FragileSettings(), lambda: _fs(mode=ALONE),
                                  lambda: sitemod.FragileSettings(error="site.yml: bad")],
                         ids=["default", "leave-alone", "error"])
def test_no_tier_sources_for_leave_alone_or_an_error(make):
    assert cli.tier_sources_for(make(), PROFILE, _SiteStub()) is None


@pytest.mark.parametrize("odd", [None, {"mode": SLOW}, "slow-deep"])
def test_no_tier_sources_for_anything_but_settings(odd):
    assert cli.tier_sources_for(odd, PROFILE, _SiteStub()) is None


@pytest.mark.parametrize("mode", ["deep", None, 1, "Slow-Deep"])
def test_no_tier_sources_for_a_mode_off_the_list(mode):
    assert cli.tier_sources_for(dataclasses.replace(_fs(), mode=mode), PROFILE, _SiteStub()) is None


def test_no_tier_sources_when_building_them_raises(capsys):
    """Lane r1 sfh MINOR-2: a build that raises still gives no sources (fail closed), but never silently: one warning
    on stderr and the error in the caller's list (the CLI puts it in run.json fragile_settings)."""
    class Broken:
        def ports_extra(self):
            raise RuntimeError("unexpected")
    errors: list = []
    assert cli.tier_sources_for(_fs(), PROFILE, Broken(), errors=errors) is None
    assert errors == [cli.SOURCES_UNBUILT.format(kind="RuntimeError")]
    err = capsys.readouterr().err
    assert err == f"scan: warning: {errors[0]}\n" and "fragile checks are off for this run" in err
    assert cli.tier_sources_for(_fs(), PROFILE, Broken()) is None          # no list given: still warned, still None
    assert capsys.readouterr().err == err


@pytest.mark.parametrize("make", [lambda: _fs(mode=ALONE), lambda: sitemod.FragileSettings(error="site.yml: bad"),
                                  lambda: _fs(mode=SLOW)], ids=["leave-alone", "error", "built"])
def test_no_build_error_recorded_unless_the_build_raised(make, capsys):
    errors: list = []
    cli.tier_sources_for(make(), PROFILE, _SiteStub(), errors=errors)
    assert errors == [] and capsys.readouterr().err == ""


def test_no_tier_sources_when_an_error_rides_with_a_deep_mode():
    fs = dataclasses.replace(_fs(mode=SLOW), error="cli: bad")
    assert cli.tier_sources_for(fs, PROFILE, _SiteStub()) is None


@pytest.mark.parametrize("mode", [SLOW, LIGHT])
def test_tier_sources_carry_the_product_rules_alone_and_the_resolved_settings(mode):
    fs = _fs(mode=mode, deep=["192.0.2.0/28"], ot=True)
    ts = cli.tier_sources_for(fs, PROFILE, _SiteStub())
    assert type(ts) is TierSources
    assert ts.rules == cli.CONFIG / "rules.yml" and ts.oui == oui.DEFAULT_OUI     # never the site's rules.yml
    assert ts.profile is PROFILE and ts.ports_extra == (8443,)
    assert ts.mode == mode and ts.fragile_deep == (Net("192.0.2.0/28"),) and ts.ot_light is True
    assert type(ts.fragile_deep) is tuple and all(type(n) is Net for n in ts.fragile_deep)


# --- the CLI end to end (the gate real, the pipeline a recorder) -------------------------------------------------------------

def _with_keys(site_dir: Path, text: str):
    f = site_dir / "site.yml"
    f.write_text(f.read_text() + text)


def _run(tmp_path, monkeypatch, site_text="", more=(), eng_keys=None):
    site = use_site(tmp_path, monkeypatch)
    if site_text:
        _with_keys(site.dir, site_text)
    approve(site)
    if eng_keys:
        f = site.engagements_dir() / f"{tc.EID}.yml"
        doc = yaml.safe_load(f.read_text())
        doc.pop("checksum")
        doc |= eng_keys
        doc["checksum"] = engagement.checksum(doc, tc.EID, site.name)
        f.write_text(yaml.safe_dump(doc, sort_keys=False))
    seen = stub_pipeline(monkeypatch)
    rc = cli.main(run_args(*more))
    log = tmp_path / "runs" / tc.SITE / "audit.jsonl"
    return rc, seen, [r for r in (audit_lines(tmp_path) if log.exists() else []) if r.get("result") == "SETTINGS"]


def test_a_default_site_runs_with_no_tier_sources_and_no_audit_line(tmp_path, monkeypatch):
    """Today's run, today's audit log: nothing said, nothing built, no SETTINGS line (test_cli pins one line per call)."""
    rc, seen, lines = _run(tmp_path, monkeypatch)
    assert rc == 0
    g = seen["ctx"].guard
    assert g.tier_sources is None and g.hv_sources is None
    assert lines == []


def test_a_site_that_says_anything_gets_the_audit_line_even_with_no_tier_sources(tmp_path, monkeypatch):
    rc, seen, lines = _run(tmp_path, monkeypatch, "fragile_ot_light: true\n")
    assert rc == 0 and seen["ctx"].guard.tier_sources is None
    assert len(lines) == 1 and lines[0]["tool"] == "tierplan" and lines[0]["mode"] == ALONE
    assert lines[0]["tier_sources"] is False and lines[0]["error"] is None and lines[0]["fragile_ot_light"] is True
    assert lines[0]["site"] == tc.SITE and lines[0]["engagement"] == tc.EID          # the run's own audit keys


def test_a_slow_deep_site_gives_the_guard_its_tier_sources_and_never_hv_sources(tmp_path, monkeypatch):
    rc, seen, lines = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\nfragile_deep: [192.0.2.0/28]\n")
    assert rc == 0
    g = seen["ctx"].guard
    assert type(g.tier_sources) is TierSources and g.tier_sources.mode == SLOW
    assert g.tier_sources.fragile_deep == (Net("192.0.2.0/28"),) and g.tier_sources.ot_light is False
    assert g.tier_sources.profile == seen["ctx"].profile
    assert g.hv_sources is None and g.hv_on is False                    # I18: hypervisor_read off stays off
    assert len(lines) == 1 and lines[0]["mode"] == SLOW and lines[0]["tier_sources"] is True
    assert lines[0]["fragile_deep"] == ["192.0.2.0/28"]


def test_the_cli_flag_lowers_the_mode(tmp_path, monkeypatch):
    rc, seen, lines = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\n", more=("--fragile", LIGHT))
    assert rc == 0 and seen["ctx"].guard.tier_sources.mode == LIGHT
    assert lines[0]["said"] == {"site": SLOW, "engagement": None, "cli": LIGHT}


def test_the_cli_flag_never_raises_the_mode(tmp_path, monkeypatch):
    rc, seen, lines = _run(tmp_path, monkeypatch, "fragile_mode: light-only\n", more=("--fragile", SLOW))
    assert rc == 0 and seen["ctx"].guard.tier_sources.mode == LIGHT


def test_the_cli_flag_leave_alone_gives_no_tier_sources(tmp_path, monkeypatch):
    rc, seen, _ = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\n", more=("--fragile", ALONE))
    assert rc == 0 and seen["ctx"].guard.tier_sources is None


def test_the_cli_flag_cannot_raise_the_default(tmp_path, monkeypatch):
    rc, seen, _ = _run(tmp_path, monkeypatch, more=("--fragile", SLOW))
    assert rc == 0 and seen["ctx"].guard.tier_sources is None


def test_an_unknown_cli_mode_is_refused_by_the_parser(tmp_path, monkeypatch, capsys):
    use_site(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        cli.main(run_args("--fragile", "deep"))


def test_the_engagement_cap_binds_the_run(tmp_path, monkeypatch):
    rc, seen, lines = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\nfragile_ot_light: true\n",
                           eng_keys={"fragile_mode": LIGHT, "fragile_ot_light": False})
    assert rc == 0
    ts = seen["ctx"].guard.tier_sources
    assert ts.mode == LIGHT and ts.ot_light is False


def test_an_engagement_leave_alone_gives_no_tier_sources(tmp_path, monkeypatch):
    rc, seen, _ = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\n", eng_keys={"fragile_mode": ALONE})
    assert rc == 0 and seen["ctx"].guard.tier_sources is None


def test_a_site_key_that_does_not_read_runs_with_no_tier_sources_and_says_why(tmp_path, monkeypatch, capsys):
    rc, seen, lines = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\nfragile_budget_minutes: 99\n")
    assert rc == 0 and seen["ctx"].guard.tier_sources is None
    assert "fragile_budget_minutes" in lines[0]["error"] and lines[0]["mode"] == ALONE
    assert "fragile_budget_minutes" in capsys.readouterr().err


def test_fragile_deep_never_widens_the_scope_deny_wins(tmp_path, monkeypatch):
    """scope minus deny wins: a fragile_deep network over the denied 192.0.2.250 changes nothing the guard allows."""
    rc, seen, _ = _run(tmp_path, monkeypatch, "fragile_mode: slow-deep\nfragile_deep: [192.0.2.248/29]\n")
    assert rc == 0
    g = seen["ctx"].guard
    assert Net("192.0.2.248/29") in g.tier_sources.fragile_deep
    assert g.ctx.scope.allows("192.0.2.250") is False
    assert g.ctx.scope.allows("192.0.2.2") is True


def test_the_flag_is_shown_in_help_since_t11(capsys):
    with pytest.raises(SystemExit):
        cli.main(["run", "--help"])
    out = " ".join(capsys.readouterr().out.split())                 # argparse wraps the help line
    assert "--fragile" in out and "never raises it above the site or the engagement" in out


def test_the_flag_takes_only_the_three_modes():
    run = next(a for a in cli.build_parser()._subparsers._group_actions[0].choices["run"]._actions
               if "--fragile" in a.option_strings)
    assert tuple(run.choices) == guardmod.MODES and run.default is None and run.help != argparse.SUPPRESS


def test_the_cli_builds_the_guard_with_tier_sources_from_one_call():
    import inspect
    src = inspect.getsource(cli.cmd_run)
    assert src.count("tier_sources=tier_sources") == 1
    assert src.count("tier_sources_for(") == 1
    assert "hv_sources=tier" not in src


# --- review 9e9ee288 minors: engagement strictness (2), the decoy pins (3), the one build site (5) ----------------------------

# finding 2: a cap is read only by its exact top-level name; a misspelt or miscased lookalike must be refused, never
# silently dropped so that the site's (less cautious) mode runs
@pytest.mark.parametrize("key, value", [
    ("fragile-mode", ALONE), ("fragile_modes", ALONE), ("Fragile_mode", ALONE), ("fragile_ot_lite", False),
    ("fragile_deep_nets", ["192.0.2.0/28"]),
], ids=["hyphen", "plural", "miscased", "ot-lite", "deep-nets"])
def test_an_engagement_key_that_only_looks_like_a_cap_is_refused(eng_site, key, value):
    with pytest.raises(EngagementError, match="unknown fragile"):
        _eng(eng_site, **{key: value})


def test_an_engagement_with_a_cap_and_a_lookalike_is_still_refused(eng_site):
    with pytest.raises(EngagementError, match="unknown fragile"):
        _eng(eng_site, fragile_mode=ALONE, **{"fragile-mode": SLOW})


@pytest.mark.parametrize("container, inner", [
    ("notes", {"fragile_mode": ALONE}),
    ("notes", [{"fragile_mode": ALONE}]),                     # NEXT 632 nit 4: through lists too (mutant N10)
    ("window", {"fragile_mode": ALONE}),
    ("approver", {"fragile_mode": ALONE}),
], ids=["notes-mapping", "notes-list", "window-indent-slip", "approver-indent-slip"])
def test_a_fragile_key_below_the_top_level_is_refused(eng_site, container, inner):
    # review 81d104ec finding 2: a `fragile*` key at any depth below the top level must be refused, not silently
    # inert. The realistic shape is an indentation slip under window/approver (which accept extra keys), p1 E5/E6.
    doc = base_doc(eng_site)
    doc[container] = inner if isinstance(inner, list) else dict(doc.get(container, {})) | inner
    with pytest.raises(EngagementError, match="fragile"):
        _engagement("x.yml", doc["id"], eng_site.name, doc)


# NEXT 632 finding 2: the walk is iterative with a seen-set, so a crafted alias can neither recurse nor blow up
def _write_with_tail(site, tail: str) -> str:
    """A signed engagement file whose document is the plain valid one plus `tail` (an alias graph, which safe_dump
    cannot write); the checksum is over what `_engagement` understands (the unknown `notes` key is ignored)."""
    from test_engagement import EID, doc_checksum
    doc = base_doc(site)
    cs = doc_checksum(doc, EID, site.name)
    d = site.dir / "engagements"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{EID}.yml").write_text(yaml.safe_dump(doc, sort_keys=False) + tail + f"checksum: {cs}\n", encoding="utf-8")
    return EID


@pytest.mark.parametrize("text", ["notes: &a [*a]\n", "notes: &a {k: *a}\n"], ids=["self-list", "self-mapping"])
def test_a_self_referencing_alias_is_refused_or_loads_never_crashes(eng_site, text):
    eid = _write_with_tail(eng_site, text)
    try:
        engagement.load_engagement(eng_site, eid)
    except EngagementError:
        pass                                                    # refused is fine; RecursionError (or any other) is not


def _alias_graph(levels: int, fan: int = 10) -> str:
    """A chain of shared aliases: `fan` references per level, so 10**levels leaf paths out of `levels` containers.
    The review's 336-byte shape; walking each path separately (the old recursion) is about an hour at 10 levels."""
    lines = ["a0: &a0 [" + ", ".join(["x"] * fan) + "]"]
    lines += [f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * fan) + "]" for i in range(1, levels)]
    return "notes:\n" + "\n".join("  " + line for line in lines) + "\n"


def test_a_chain_of_shared_aliases_finishes_in_well_under_a_second(eng_site):
    eid = _write_with_tail(eng_site, _alias_graph(12))
    started = time.perf_counter()
    try:
        engagement.load_engagement(eng_site, eid)
    except EngagementError:
        pass                                                    # refused or loaded: both finish, and fast
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0, f"the fragile-key walk took {elapsed:.2f}s on a 12-level shared-alias graph"


@pytest.mark.parametrize("key, value", [("fragile_mode", LIGHT), ("fragile_deep", "none"),
                                        ("fragile_ot_light", False)])
def test_a_written_engagement_that_names_a_fragile_key_twice_is_refused(eng_site, key, value):
    from test_engagement import write_doc
    doc = base_doc(eng_site) | {key: value}
    f = write_doc(eng_site, doc)                 # signed for the value loaded, so only the second line can refuse it
    f.write_text(f.read_text() + f"{key}: {value}\n")
    with pytest.raises(EngagementError, match="one plain top-level line"):
        engagement.load_engagement(eng_site, doc["id"])


def test_a_written_engagement_with_a_quoted_fragile_key_is_refused(eng_site):
    from test_engagement import write_doc
    doc = base_doc(eng_site) | {"fragile_mode": LIGHT}
    f = write_doc(eng_site, doc)                 # signed for what YAML loads from either spelling
    f.write_text(f.read_text().replace("fragile_mode: light-only", '"fragile_mode": light-only'))
    with pytest.raises(EngagementError, match="one plain top-level line"):
        engagement.load_engagement(eng_site, doc["id"])


# finding 1 (r1 finding 2, not closed): the cap's one line plus its block, loaded alone, must equal the loaded
# value, and an absent key must be named by no line. These are the p1 twins: a second spelling YAML reads over
# the plain line, and decoys inside a multi-line scalar.
ENG_TWINS = {
    "quoted-twin": ('fragile_mode: leave-alone\n"fragile_mode": slow-deep\n', {"fragile_mode": SLOW}),
    "single-quoted-twin": ("fragile_mode: leave-alone\n'fragile_mode': slow-deep\n", {"fragile_mode": SLOW}),
    "explicit-key-twin": ("fragile_mode: leave-alone\n? fragile_mode\n: slow-deep\n", {"fragile_mode": SLOW}),
    "tagged-key-twin": ("fragile_mode: leave-alone\n!!str fragile_mode: slow-deep\n", {"fragile_mode": SLOW}),
    "decoy-plus-quoted-twin": ('notes_x: "a\nfragile_mode: leave-alone\nb"\n"fragile_mode": slow-deep\n',
                               {"notes_x": "a fragile_mode: leave-alone b", "fragile_mode": SLOW}),
    "decoy-only-mode": ('notes_x: "a\nfragile_mode: leave-alone\nb"\n',
                        {"notes_x": "a fragile_mode: leave-alone b"}),
    "decoy-only-ot": ('notes_x: "a\nfragile_ot_light: false\nb"\n',
                      {"notes_x": "a fragile_ot_light: false b"}),
    "deep-twin": ('fragile_deep: [192.0.2.0/28]\n"fragile_deep": [192.0.2.0/25]\n',
                  {"fragile_deep": ["192.0.2.0/25"]}),
    # NEXT 632 finding 1: YAML reads "\x5f" as "_", so this line names the cap to the loader but not to
    # fragile_cap_lines; only the load-alone compare (mutant N1's target) refuses it.
    "escaped-key-twin": ('fragile_mode: leave-alone\n"fragile\\x5fmode": slow-deep\n', {"fragile_mode": SLOW}),
    "escaped-deep-twin": ('fragile_deep: [192.0.2.0/28]\n"fragile\\x5fdeep": [192.0.2.0/25]\n',
                          {"fragile_deep": ["192.0.2.0/25"]}),
}


@pytest.mark.parametrize("cid", list(ENG_TWINS))
def test_a_written_engagement_twin_or_decoy_is_refused(eng_site, cid):
    from test_engagement import EID, doc_checksum
    tail, loaded = ENG_TWINS[cid]
    doc = base_doc(eng_site)
    cs = doc_checksum(dict(doc) | loaded, EID, eng_site.name)   # signed for what YAML loads, so only the line check refuses
    d = eng_site.dir / "engagements"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{EID}.yml").write_text(yaml.safe_dump(doc, sort_keys=False) + tail + f"checksum: {cs}\n", encoding="utf-8")
    with pytest.raises(EngagementError, match="one plain top-level line"):
        engagement.load_engagement(eng_site, EID)


# finding 4 (nit): site.yml's fragile_deep list is compared with what its line and block load alone, so a quoted
# second line cannot narrow or widen what the site approves
@pytest.mark.parametrize("text", [
    'fragile_deep: [192.0.2.0/28]\n"fragile_deep": [192.0.2.0/25]\n',
    'notes_x: "a\nfragile_deep: [192.0.2.0/28]\nb"\n"fragile_deep": [192.0.2.0/25]\n',
    # NEXT 632 finding 1: YAML reads "\x5f" as "_", so this line names fragile_deep to the loader but not to
    # fragile_cap_lines; only the load-alone compare (_fragile_deep -> fragile_cap_line_ok) refuses it.
    'fragile_deep: [192.0.2.0/28]\n"fragile\\x5fdeep": [192.0.2.0/25]\n',
], ids=["quoted-twin", "decoy-plus-quoted-twin", "escaped-key-twin"])
def test_a_site_fragile_deep_twin_is_refused(tmp_path, text):
    fs = _site(tmp_path, text).fragile
    assert fs.error and "fragile_deep" in fs.error, fs
    assert _cautious(fs), fs


# finding 3: dropping the line-word == loaded-value check survives every other test (p5); these two decoys kill it
def test_a_decoy_plain_line_never_supplies_a_mode(tmp_path):
    fs = _site(tmp_path, 'notes_x: "a\nfragile_mode: leave-alone\nb"\n"fragile_mode": slow-deep\n').fragile
    assert fs.error and "fragile_mode" in fs.error, fs
    assert _cautious(fs), fs


def test_a_decoy_plain_line_never_turns_ot_light_on(tmp_path):
    fs = _site(tmp_path, 'notes_x: "a\nfragile_ot_light: false\nb"\n"fragile_ot_light": true\n').fragile
    assert fs.error and "fragile_ot_light" in fs.error, fs
    assert _cautious(fs), fs


# finding 5 (nit): the pin must also see an aliased import, replace() on a `.tier_sources`, annotated/augmented or
# tuple assignments and setattr(x, "tier_sources", ...), not only a direct call and a plain Assign
def _ts_target(node) -> bool:
    """A `.tier_sources` attribute target, or a tuple/list/starred assignment holding one."""
    if isinstance(node, ast.Attribute):
        return node.attr == "tier_sources"
    if isinstance(node, (ast.Tuple, ast.List)):
        return any(_ts_target(e) for e in node.elts)
    if isinstance(node, ast.Starred):
        return _ts_target(node.value)
    return False


def _ts_where(rel: str, parents: dict, node) -> tuple:
    fn = parents.get(node)
    while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        fn = parents.get(fn)
    cls = parents.get(fn)
    return (rel, getattr(fn, "name", None), getattr(cls, "name", None))


def _tier_sources_hits(tree: ast.AST, rel: str) -> tuple[list[str], list[tuple]]:
    """Every place a module builds a TierSources or overwrites a Guard.tier_sources: a direct or aliased call,
    replace() on a `.tier_sources`, a plain/annotated/augmented or tuple assignment, and
    setattr(x, "tier_sources", ...)."""
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    aliases = {"TierSources"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "scanengine.guard":
            aliases |= {a.asname for a in node.names if a.name == "TierSources" and a.asname}
    calls: list[str] = []
    assigns: list[tuple] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name in aliases or (name == "replace" and any(
                    isinstance(a, ast.Attribute) and a.attr == "tier_sources" for a in node.args)):
                calls.append(rel)
            elif (name == "setattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
                  and node.args[1].value == "tier_sources"):
                assigns.append(_ts_where(rel, parents, node))
        targets: list = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets = [node.target]
        if any(_ts_target(t) for t in targets):
            assigns.append(_ts_where(rel, parents, node))
    return calls, assigns


_TS_SNIPPETS = {
    "direct-call": "from scanengine.guard import TierSources\ndef f():\n    return TierSources()\n",
    "alias-import": "from scanengine.guard import TierSources as TS\ndef f():\n    return TS()\n",
    "attribute-call": "def f(g):\n    return g.TierSources()\n",
    "replace-attr": "import dataclasses\ndef f(ctx):\n    return dataclasses.replace(ctx.guard.tier_sources, mode='x')\n",
    "attribute-assign": "def f(ctx, ts):\n    ctx.guard.tier_sources = ts\n",
    "annotated-assign": "def f(ctx, ts):\n    ctx.guard.tier_sources: object = ts\n",
    "augmented-assign": "def f(ctx, ts):\n    ctx.guard.tier_sources |= ts\n",
    "tuple-assign": "def f(ctx, ts):\n    ctx.guard.tier_sources, y = ts, 1\n",
    "setattr-literal": "def f(ctx, ts):\n    setattr(ctx.guard, 'tier_sources', ts)\n",
}


@pytest.mark.parametrize("snip", list(_TS_SNIPPETS), ids=list(_TS_SNIPPETS))
def test_the_tier_sources_pin_sees_every_build_or_overwrite_shape(snip):
    calls, assigns = _tier_sources_hits(ast.parse(_TS_SNIPPETS[snip]), "synthetic.py")
    assert calls or assigns


def test_the_tier_sources_pin_ignores_unrelated_code():
    calls, assigns = _tier_sources_hits(
        ast.parse("from scanengine.guard import Guard\ndef f(s, g):\n"
                  "    g.tier_plan = 1\n    return s.replace('a', 'b')\n"), "synthetic.py")
    assert calls == [] and assigns == []


def test_tier_sources_are_built_only_at_the_one_cli_build_and_assigned_only_in_guard_init():
    root = Path(__file__).resolve().parents[1]
    calls: list[str] = []
    assigns: list[tuple] = []
    for base in ("scanengine", "app"):
        for py in sorted((root / base).rglob("*.py")):
            rel = py.relative_to(root).as_posix()
            found_calls, found_assigns = _tier_sources_hits(ast.parse(py.read_text(encoding="utf-8")), rel)
            calls += found_calls
            assigns += found_assigns
    assert calls == ["scanengine/cli.py"]
    assert assigns == [("scanengine/guard.py", "__init__", "Guard")]


# finding 3 (record): every error object takes FRAGILE_MODE_FAILED, kept apart from the absent-key default; T11
# can change the default without changing what an unreadable key falls back to
def test_the_failure_mode_is_a_separate_constant_from_the_default():
    assert sitemod.FRAGILE_MODE_FAILED == ALONE
    assert sitemod.FRAGILE_MODE_DEFAULT == ALONE          # unchanged by T11; a change needs Swayam (T9-Q1-4D)


# NEXT 632 finding 3: one row per FRAGILE_MODE_FAILED path — engagement.py:497 (outer broad except), :504 (not a
# FragileSettings), :507 (the site error carried), :512 (off()), site.py:639 (_FragileBad) and :642 (broad except).
def _failed_outer_except(tmp_path, monkeypatch):
    def boom(*a):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(engagement, "_fragile_settings", boom)
    return engagement.fragile_settings(_fs(), None, None)


def _failed_not_a_settings(tmp_path, monkeypatch):
    return engagement.fragile_settings({"mode": SLOW}, None, None)           # not a FragileSettings


def _failed_site_error_carried(tmp_path, monkeypatch):
    return engagement.fragile_settings(sitemod.FragileSettings(error="site.yml: fragile_mode must be ..."), None, None)


def _failed_off_bad_cli(tmp_path, monkeypatch):
    return engagement.fragile_settings(_fs(), None, "not-a-mode")            # off(): the cli mode does not read


def _failed_site_bad_key(tmp_path, monkeypatch):
    return _site(tmp_path, "fragile_budget_minutes: 99\n").fragile           # a key that does not read


def _failed_site_broad_except(tmp_path, monkeypatch):
    def boom(*a):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(sitemod, "_fragile_budget", boom)
    return _site(tmp_path).fragile


_FAILED_PATHS = {
    "engagement-outer-except": _failed_outer_except,
    "engagement-not-a-settings": _failed_not_a_settings,
    "engagement-site-error": _failed_site_error_carried,
    "engagement-off": _failed_off_bad_cli,
    "site-bad-key": _failed_site_bad_key,
    "site-broad-except": _failed_site_broad_except,
}


@pytest.mark.parametrize("path", list(_FAILED_PATHS))
def test_every_failure_mode_path_takes_the_failed_constant(path, tmp_path, monkeypatch):
    monkeypatch.setattr(engagement, "FRAGILE_MODE_FAILED", LIGHT)
    monkeypatch.setattr(sitemod, "FRAGILE_MODE_FAILED", LIGHT)
    got = _FAILED_PATHS[path](tmp_path, monkeypatch)
    assert got.error and got.mode == LIGHT, got


def test_a_resolver_error_takes_the_failure_mode(eng_site, monkeypatch):
    monkeypatch.setattr(engagement, "FRAGILE_MODE_FAILED", LIGHT)
    got = engagement.fragile_settings(_fs(), None, "not-a-mode")             # off(): the cli mode does not read
    assert got.error and "cli" in got.error and got.mode == LIGHT


# finding 6 (nit): an engagement error never echoes an unbounded value or key list
def test_an_engagement_error_is_bounded_to_400_characters(eng_site):
    with pytest.raises(EngagementError) as bad_mode:
        _eng(eng_site, fragile_mode="x" * 5000)
    assert len(str(bad_mode.value)) <= 400
    many = base_doc(eng_site) | {f"fragile_k{i}": 1 for i in range(500)}
    with pytest.raises(EngagementError) as bad_keys:
        _engagement("x.yml", many["id"], eng_site.name, many)
    assert len(str(bad_keys.value)) <= 400
