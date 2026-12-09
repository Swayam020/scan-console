"""FIX 1 round 2 (critical-reviewer 9275eada APPROVE-WITH-CHANGES; the pen's rulings, 30 Nov).

1. `extra_only` is a required keyword of classify: a caller that forgets it fails, never judges on the listed ports alone.
4. (c) The stripped view takes off every port the extra calls send, signature ports included (it can only add marks):
   an HP NIC with [80, 902] under `quick` keeps printer-maker. Invariant: what classify strips is exactly what the
   ports stage's extra calls listed, for every profile x naabu x site extras.
3. Full nmap-only with a site extra: the pipeline strips that run's list (a wrong naabu flag would strip nothing).
Synthetic RFC 5737 addresses only; FakeGuard answers every call.
"""
from dataclasses import replace

import pytest

import test_autofragile as ta
import test_ports_site_fragile as tp
from helpers import FakeGuard, make_ctx, tool_infos
from scanengine import autofragile, pipeline, rules
from scanengine.stages import ports

IP = "192.0.2.10"
PROFILES = tp.PROFILES


def spy_classify(monkeypatch):
    seen = {}
    real = autofragile.classify

    def spy(*a, **kw):
        seen.update(kw)
        return real(*a, **kw)
    monkeypatch.setattr(autofragile, "classify", spy)
    return seen


def test_classify_without_extra_only_fails(tmp_path):
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac("hpinc"), "family": "unix-like"}], {IP: [80, 443]})
    with pytest.raises(TypeError):
        autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES)
    with pytest.raises(TypeError):                                   # keyword only, never a fifth position
        autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, ())


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_an_hp_nic_with_80_and_902_under_quick_keeps_printer_maker(tmp_path, monkeypatch, naabu):
    """902 is a signature port (ESXi, needs 443 too) that only the extra call lists under quick's top 100."""
    seen = spy_classify(monkeypatch)
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac("hpinc"), "family": "unix-like"}], {IP: [80, 902]})
    tools = tool_infos("nmap", "naabu") if naabu else tool_infos("nmap")
    ctx = replace(make_ctx(tmp_path, guard=FakeGuard(tmp_path), profile=PROFILES["quick"], tools=tools),
                  config_dir=ta.CONFIG_RULES.parent)
    found, why = pipeline._classified(ctx, ta.OUI)
    assert why is None and 902 in seen["extra_only"]
    assert found[IP]["signature"] == "printer-maker"
    assert "without the extra-call ports 902" in found[IP]["why"]


@pytest.mark.parametrize("k8s", [False, True], ids=["no-k8s", "k8s"])
@pytest.mark.parametrize("extras", [(), (23456,)], ids=["no-site-extras", "site-extra"])
@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
@pytest.mark.parametrize("name", ["quick", "standard", "full"])
def test_what_classify_strips_is_every_port_the_extra_calls_send(tmp_path, monkeypatch, name, naabu, extras, k8s):
    """347: every port the extra calls send is stripped (sent <= strip), and anything stripped beyond what was sent is
    a NodePort (strip - sent <= 30000-32767): the range is stripped wherever the NodePort call can run, called or not."""
    tp.setup(tmp_path, live=tp.K8S_LIVE if k8s else None)
    guard = tp.k8s_guard(tmp_path) if k8s else tp.world_guard(tmp_path)
    tools = tool_infos("nmap", "naabu") if naabu else tool_infos("nmap")
    extras = (*extras, 6443) if k8s else extras        # quick lists 6443 only as a site extra
    ctx = make_ctx(tmp_path, guard, profile=PROFILES[name], tools=tools, scope=tp.FRAG_SCOPE, ports_extra=extras)
    ports.run(ctx)
    sent = {p for _, args in guard.calls
            if any(f in args for f in (*tp.FIRST_FILES, *tp.FRAG_FILES, tp.NODEPORT_FILE)) for p in tp.listed(args)}
    seen = spy_classify(monkeypatch)
    _, why = pipeline._classified(ctx, {})
    assert why is None
    strip = set(seen["extra_only"])
    assert sent <= strip and strip - sent <= tp.NODEPORTS
    assert (tp.NODEPORTS <= sent) == (k8s and naabu and name != "full")      # the call ran exactly there
    if name == "full" and naabu:
        assert sent == set() and list(seen["extra_only"]) == []


def test_full_nmap_only_strips_the_site_extra_and_the_profiles(tmp_path, monkeypatch):
    seen = spy_classify(monkeypatch)
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac("hpinc"), "family": "unix-like"}], {IP: [80, 443, 23456]})
    ctx = replace(make_ctx(tmp_path, guard=FakeGuard(tmp_path), profile=PROFILES["full"], tools=tool_infos("nmap"),
                           ports_extra=(23456,)), config_dir=ta.CONFIG_RULES.parent)
    found, why = pipeline._classified(ctx, ta.OUI)
    ruleset = rules.load_layers(ta.CONFIG_RULES.parent / "rules.yml", None)
    assert why is None and seen["extra_only"] == autofragile.extra_ports(PROFILES["full"], (23456,), ruleset, False)
    assert 23456 in seen["extra_only"]
    assert found[IP]["signature"] == "printer-maker"
    # the same run with naabu: full lists every port in one call, so nothing is stripped and 23456 spares the NIC
    # (23456 is a made-up site extra; the old 4840 is an OT signature port since NEXT 343 T2)
    seen.clear()
    ctx = replace(ctx, tools=tool_infos("nmap", "naabu"))
    found, _ = pipeline._classified(ctx, ta.OUI)
    assert list(seen["extra_only"]) == [] and IP not in found
