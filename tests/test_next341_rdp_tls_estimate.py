"""NEXT 341 (1 Dec, laptop scan QA; pen ruling: keep testssl on RDP, estimate it per wave). The office's "legacy TLS 1.0/1.1
on RDP" findings come from testssl (tls.json -> rules.yml tls-legacy-protocol), so RDP stays in the TLS stage. But a testssl
over RDP's TLS (ms-wbt-server on 3389: testssl cannot tell the service, so it runs every protocol and cipher check without
the HTTP ones) takes far longer than the 75 s a mass wave was billed: every recorded round from 26 Nov on that held an RDP
target lasted 91-128 s, and the round ends when that target ends (24 Nov, when every target ran faster: 71 and 77 s).
Office network only: re-measure on another network (UNKNOWN-ENV-30N). Now pipeline._exact_inputs counts the RDP targets of each round (ints
only) and estimate._tls bills a lone RDP call at TLS_S_PER_RDP_WAVE, and a mass call holding one at max(its waves x 75 s,
TLS_S_PER_RDP_WAVE): it ends when its slowest target does, and it refills its slots as children end, so the RDP target
need not add a wave (NEXT 341b, pen ruling on review 46260687 N1; the min(waves, RDP targets) worst case it replaces billed
two recorded 9-target calls 79-98 s over).
The share path (no TLS input known) is unchanged. Estimate only: the real scan time does not change.

Recorded numbers only (no addresses, names or run ids): round sizes, RDP targets per round, seconds."""
import math
from dataclasses import replace

from test_estimate import TLSP, _mk, _planted, _seen_inputs

from scanengine.estimate import (TLS_S_PER_LONE, TLS_S_PER_MASS_WAVE, TLS_S_PER_RDP_WAVE, estimate, over_twice)
from scanengine.intensity import SCALE, TODAY

# every recorded mass round under `scale` (parallel 8) that held an RDP target, 26 Nov to 1 Dec: (targets, seconds)
RDP_ROUNDS = [(7, 91), (3, 101), (4, 94), (3, 104), (4, 102), (3, 111), (4, 108), (3, 117), (5, 104), (4, 118), (6, 128), (4, 116),
              (9, 105), (3, 106), (9, 91), (3, 101)]
NO_RDP_ROUNDS = [(2, 77), (2, 61), (2, 66)]
EARLY_RDP_ROUNDS = [(8, 77), (4, 71)]          # 24 Nov: every target ran faster then (443 took 32-38 s, later 58-71 s)
# every recorded TLS stage with a mass call from 26 Nov on: (round_sizes, RDP targets per round, actual_s, the old estimate_s)
# (341b, review 875cc577 n2: the 26 Nov [7, 3] stage was missing; the 24 Nov ones ran faster, EARLY_RDP_ROUNDS)
RECORDED = [([4, 3], [1, 1], 211, 150), ([4, 3], [1, 1], 227, 150), ([4, 3], [1, 1], 240, 150),
            ([5, 4], [1, 1], 263, 150), ([6, 4, 1, 1], [1, 1, 0, 0], 328, 220), ([9, 3], [1, 1], 226, 225),
            ([9, 3], [1, 1], 207, 225), ([2, 2, 1, 1], [0, 0, 0, 0], 194, 220), ([7, 3], [1, 1], 207, 150)]


def _cin(sizes, rdp, named=0, rdp_named=0):
    return {"targets": sum(sizes) + named, "round_sizes": sizes, "named": named, "rdp_rounds": rdp, "rdp_named": rdp_named}


def test_an_rdp_round_runs_past_the_mass_wave():
    secs = sorted(s for _n, s in RDP_ROUNDS)
    assert min(secs) > TLS_S_PER_MASS_WAVE and max(s for _n, s in NO_RDP_ROUNDS) <= TLS_S_PER_MASS_WAVE + 2
    assert TLS_S_PER_RDP_WAVE == 115
    assert secs[len(secs) // 2] <= TLS_S_PER_RDP_WAVE <= max(secs)      # above the median, under the slowest
    assert len(RDP_ROUNDS) == 16 and all(s <= TLS_S_PER_RDP_WAVE for _n, s in EARLY_RDP_ROUNDS)


def test_the_recorded_stages_come_closer():
    for sizes, rdp, _actual, old in RECORDED:
        assert estimate("tls", {"targets": sum(sizes), "round_sizes": sizes, "named": 0}, SCALE) == old   # the old model
    new = [estimate("tls", _cin(sizes, rdp), SCALE) for sizes, rdp, _a, _o in RECORDED]
    assert new == [230, 230, 230, 230, 300, 265, 265, 220, 230]           # 341b: the [9, 3] stages 305 -> 265
    assert sum(abs(n - a) for n, (_s, _r, a, _o) in zip(new, RECORDED)) \
        < sum(abs(o - a) for _s, _r, a, o in RECORDED)                                 # 239 s off in all, was 551 s
    assert not any(over_twice(n, a) for n, (_s, _r, a, _o) in zip(new, RECORDED))
    # the stage without RDP keeps its estimate exactly
    assert new[7] == RECORDED[7][3]


def test_a_lone_rdp_call_costs_the_rdp_figure_and_a_mass_call_at_least_it():
    W, L, R = TLS_S_PER_MASS_WAVE, TLS_S_PER_LONE, TLS_S_PER_RDP_WAVE
    assert estimate("tls", _cin([20], [0]), SCALE) == 3 * W                         # no RDP: as before
    # 341b: a mass call costs max(its waves x 75 s, 115 s when it holds an RDP target)
    assert estimate("tls", _cin([8], [1]), SCALE) == R                              # one wave: the RDP target sets it
    assert estimate("tls", _cin([9], [1]), SCALE) == 2 * W                          # two waves already cost more
    assert estimate("tls", _cin([20], [1]), SCALE) == 3 * W                         # the call refills its slots
    assert estimate("tls", _cin([20], [5]), SCALE) == 3 * W                         # however many it holds
    assert estimate("tls", _cin([8, 9], [1, 1]), SCALE) == R + 2 * W                # per call, never across calls
    assert estimate("tls", _cin([4, 1], [0, 1]), SCALE) == W + R                    # a lone RDP call
    assert estimate("tls", _cin([3], [0], named=2, rdp_named=1), SCALE) == W + L + R   # a name target on RDP
    # tls.run's sequential path (parallel 1, or under 2 plain targets): every target lone
    assert estimate("tls", _cin([2], [1]), replace(SCALE, tls_parallel=1)) == L + R
    assert estimate("tls", _cin([1], [1], named=1), SCALE) == R + L
    assert estimate("tls", _cin([1], [0], named=1, rdp_named=1), SCALE) == L + R    # a name target on RDP, sequential
    assert estimate("tls", _cin([4], [1]), TODAY) == R                              # today: one wave of 4


def test_unusable_rdp_counts_bill_as_before():
    base = {"targets": 7, "round_sizes": [4, 3], "named": 0}
    old = estimate("tls", base, SCALE)
    assert estimate("tls", base | {"rdp_rounds": [1, 0], "rdp_named": 0}, SCALE) != old          # a usable count is used
    for bad in ({"rdp_rounds": [1]}, {"rdp_rounds": [1, 0, 0]}, {"rdp_rounds": [5, 0]}, {"rdp_rounds": [-1, 0]},
                {"rdp_rounds": [True, 0]}, {"rdp_rounds": ["1", 0]}, {"rdp_rounds": "1,1"},
                {"rdp_rounds": [1, 1], "rdp_named": 1}, {"rdp_rounds": [1, 1], "rdp_named": -1},
                {"rdp_rounds": [1, 1], "rdp_named": True}):
        assert estimate("tls", base | {"rdp_named": 0} | bad, SCALE) == old, bad
    assert estimate("tls", base | {"rdp_rounds": [1, 1]}, SCALE) == old                            # no rdp_named
    # the share path never reads them
    assert estimate("tls", {"targets": 16, "rdp_rounds": [3]}, SCALE) == estimate("tls", {"targets": 16}, SCALE)


RDP = lambda n=3389, svc="ms-wbt-server": {"port": n, "proto": "tcp", "service": svc, "scripts": {"ssl-cert": "x"}, "product": ""}  # noqa: E731


def test_pipeline_counts_the_rdp_targets_of_each_round(tmp_path, monkeypatch):
    versions = {"192.0.2.1": {"ports": [TLSP(443), RDP()]}, "192.0.2.2": {"ports": [RDP()]}}
    ports = {ip: [{"port": p["port"], "proto": "tcp"} for p in v["ports"]] for ip, v in versions.items()}
    cin, counts = _seen_inputs(monkeypatch, _planted(_mk(tmp_path, "s"), ports, versions), "tls", SCALE)
    assert cin["round_sizes"] == [2, 1] and cin["rdp_rounds"] == [1, 1] and cin["rdp_named"] == 0
    assert all(type(n) is int for n in cin["rdp_rounds"])                       # never an address
    assert counts["estimate_s"] == 2 * TLS_S_PER_RDP_WAVE
    cin, counts = _seen_inputs(monkeypatch, _planted(_mk(tmp_path, "t"), ports, versions), "tls", TODAY)
    assert cin["round_sizes"] == [3] and cin["rdp_rounds"] == [2] and counts["estimate_s"] == TLS_S_PER_RDP_WAVE


def test_pipeline_knows_rdp_by_service_or_port_and_counts_names(tmp_path, monkeypatch):
    from scanengine.stages import tls
    todo = [("192.0.2.1", 3390, "ssl/ms-wbt-server", None), ("192.0.2.2", 3389, "", None),       # by name; by port
            ("192.0.2.3", 4000, "ms-wbt-server", None), ("192.0.2.4", 443, "https", None),
            ("192.0.2.5", 3389, "ms-wbt-server", "rdp.example.com")]
    monkeypatch.setattr(tls, "targets", lambda ctx: todo)
    cin, _counts = _seen_inputs(monkeypatch, _planted(_mk(tmp_path, "s"), {"192.0.2.1": [{"port": 443, "proto": "tcp"}]}),
                                "tls", SCALE)
    assert cin["round_sizes"] == [4] and cin["rdp_rounds"] == [3] and cin["named"] == 1 and cin["rdp_named"] == 1
    assert math.ceil(4 / SCALE.tls_parallel) == 1
