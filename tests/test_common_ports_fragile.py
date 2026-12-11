"""FIX 1 fix round (safety-reviewer 238f6397 MUST-1, the pen 30 Nov): a port only the extra call lists (the common
ports, the profile's extra_ports, the site's `ports: extra:`) can never take an auto-fragile mark away, except a port network-bgp's ports_none names (NEXT 339, decisions-log). The ports_only
signatures (printer-maker, bmc-maker, embedded-unknown-maker) match an exact port set, so one such port used to make a
device NOT fragile, and -sV, web and TLS then reached it (also true on main since AI1 for the AI ports and site extras).
classify now judges each device on its full port set AND on it minus every extra-call-only port: fragile if any view
matches. Removing ports can only add marks, so this fails closed. Also: NIT-5 5044 dropped; NIT-4 8220 added (Elastic's
documented Fleet Server port); NIT-6 `common_ports` a literal true/false in profiles.yml.
Synthetic RFC 5737 addresses; OUI test prefixes."""
import pytest

import test_autofragile as ta
from scanengine import autofragile, common_ports, rules
from scanengine.autofragile import classify
from scanengine.engagement import ProfileError, load_profiles
from scanengine.grammar import Ctx, Refused
from scanengine.guard import Guard

IP = "192.0.2.10"
PROFILES = ta.PROFILES
STANDARD = load_profiles(ta.CONFIG_RULES.parent / "profiles.yml")["standard"]
def extra_only():                                 # 23456: a made-up site extra (T2 made 4840 an OT port)
    return autofragile.extra_call_only_ports(STANDARD, (23456,), True)
CASES = [("printer-maker", "hpinc", [80, 443]), ("printer-maker", "brother", [80]),
         ("bmc-maker", "supermicro", [22, 80, 443, 5900]), ("bmc-maker", "dell", [22, 443]),
         ("embedded-unknown-maker", "unlisted", [80, 443]), ("embedded-unknown-maker", "unlisted", [8000])]
ADDED = [9443, 6443, 2375, 11434, 23456,          # common (mgmt, k8s, docker), an AI extra_ports port, the site extra
         33060, 1716, 7680, 9993]                 # item 340's common ports (7680: every Windows PC in peer mode)


def judged(tmp_path, key, ports, extra_only):
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac_of(key), "family": "unix-like"}], {IP: ports})
    return classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=extra_only)


def test_the_extra_call_only_ports_are_the_common_the_profiles_and_the_sites():
    assert extra_only() == list(dict.fromkeys([*STANDARD["extra_ports"], 23456, *common_ports.ports()]))
    assert autofragile.extra_call_only_ports(PROFILES["quick"], (), True) == []
    assert autofragile.extra_call_only_ports({"top_ports": "full"}, (23456,), True) == []     # no extra call


@pytest.mark.parametrize("sig, key, ports", CASES)
def test_today_each_ports_only_case_is_fragile(tmp_path, sig, key, ports):
    assert judged(tmp_path, key, ports, ())[IP]["signature"] == sig


@pytest.mark.parametrize("added", ADDED)
@pytest.mark.parametrize("sig, key, ports", CASES)
def test_an_extra_call_only_port_never_takes_the_mark_away(tmp_path, sig, key, ports, added):
    got = judged(tmp_path, key, [*ports, added], extra_only())
    assert got[IP]["signature"] == sig
    assert f"without the extra-call ports {added}" in got[IP]["why"]


@pytest.mark.parametrize("sig, key, ports", CASES)
def test_a_top_n_port_still_counts_as_before(tmp_path, sig, key, ports):
    """22 / 3389 / 8081 are listed by the top-1000 call: the device is judged on them as today."""
    for extra in (3389, 8081):
        before = classify(*_run(tmp_path, key, [*ports, extra]), ta.OUI, ta.SCOPE, ta.RULES, extra_only=())
        after = judged(tmp_path, key, [*ports, extra], extra_only())
        assert after == before


def _run(tmp_path, key, ports):
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac_of(key), "family": "unix-like"}], {IP: ports})
    return (tmp_path,)


def test_a_full_view_mark_is_kept_and_named_as_today(tmp_path):
    got = judged(tmp_path, "hpinc", [80, 443], extra_only())
    assert got[IP]["signature"] == "printer-maker" and "without the extra-call ports" not in got[IP]["why"]


def test_signature_order_still_wins_across_the_views(tmp_path):
    """A full-view hit of an earlier signature beats a stripped-view hit of a later one."""
    got = judged(tmp_path, "hpinc", [80, 443, 9100, 9443], extra_only())          # printer-ports (9100) is earlier
    assert got[IP]["signature"] == autofragile.classify(*_run(tmp_path, "hpinc", [80, 443, 9100]), ta.OUI, ta.SCOPE,
                                                        ta.RULES, extra_only=())[IP]["signature"]


@pytest.mark.parametrize("key, ports", [("hpinc", [80, 443, 9443]), ("supermicro", [22, 443, 5900, 9440]),
                                         ("unlisted", [80, 443, 2375])])
def test_end_to_end_the_guard_refuses_version_scans_on_it(tmp_path, key, ports):
    auto = judged(tmp_path, key, ports, extra_only())
    scope = ta.SCOPE.with_auto_fragile(list(auto))
    g = Guard(Ctx(scope, tmp_path, tmp_path / "tpl"), tmp_path / "audit.jsonl", {"nmap": "/x/nmap"})
    with pytest.raises(Refused):
        g._vet_args("nmap", ["-sT", "-sV", "-Pn", "-n", "-p", ",".join(map(str, ports)), IP, "-oX", "v.xml"])


def test_the_pipeline_passes_the_runs_extra_call_only_ports(tmp_path, monkeypatch):
    from dataclasses import replace
    from helpers import FakeGuard, make_ctx, tool_infos
    from scanengine import pipeline
    seen = {}
    real = autofragile.classify

    def spy(*a, **kw):
        seen.update(kw)
        return real(*a, **kw)
    monkeypatch.setattr(autofragile, "classify", spy)
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac("hpinc"), "family": "unix-like"}], {IP: [80, 443, 9443]})
    ctx = replace(make_ctx(tmp_path, guard=FakeGuard(tmp_path), profile=STANDARD, tools=tool_infos("nmap", "naabu"),
                           ports_extra=(23456,)), config_dir=ta.CONFIG_RULES.parent)
    found, why = pipeline._classified(ctx, ta.OUI)
    # round 2 (c): every port the extra calls send, signature ports included (tests/test_fix1_round2.py)
    ruleset = rules.load_layers(ta.CONFIG_RULES.parent / "rules.yml", None)
    assert why is None and seen["extra_only"] == autofragile.classify_strip_ports(STANDARD, (23456,), ruleset, True)
    assert set(extra_only()) <= set(seen["extra_only"])
    assert found[IP]["signature"] == "printer-maker"


# --- the list: NIT-4, NIT-5 ------------------------------------------------------------------------------------------

def test_5044_is_not_listed_it_is_also_the_lxi_instrument_port():
    assert 5044 not in common_ports.ports()


def test_8220_fleet_server_is_listed_with_elastics_doc():
    e = next(e for e in common_ports.COMMON_PORTS if e.port == 8220)
    assert e.group == "siem" and "Elastic" in e.source and "8220" in e.source


def test_12201_is_not_listed_graylogs_doc_names_no_default():
    assert 12201 not in common_ports.ports()


# --- NIT-6: common_ports is the literal word ---------------------------------------------------------------------------

BASE = "quick:\n  stages: [discover]\nstandard:\n  stages: [discover]\n"


@pytest.mark.parametrize("line", ["  common_ports: yes\n", "  common_ports: on\n", "  common_ports: TRUE\n",
                                  "  common_ports: True\n", "  common_ports: \"true\"\n"])
def test_a_yaml_word_that_is_not_the_literal_true_or_false_is_refused(tmp_path, line):
    p = tmp_path / "profiles.yml"
    p.write_text(BASE + line)
    with pytest.raises(ProfileError, match="common_ports"):
        load_profiles(p)


def test_a_second_common_ports_key_or_flow_style_is_refused(tmp_path):
    for text in (BASE + "  common_ports: false\n  common_ports: true\n",
                 BASE.replace("standard:\n  stages: [discover]\n", "standard: {stages: [discover], common_ports: true}\n")):
        p = tmp_path / "profiles.yml"
        p.write_text(text)
        with pytest.raises(ProfileError, match="common_ports"):
            load_profiles(p)


@pytest.mark.parametrize("word, want", [("true", True), ("false", False)])
def test_the_literal_words_load(tmp_path, word, want):
    p = tmp_path / "profiles.yml"
    p.write_text(BASE + f"  common_ports: {word}   # a comment\n")
    assert load_profiles(p)["standard"]["common_ports"] is want


def test_the_shipped_profiles_file_loads():
    assert STANDARD["common_ports"] is True
