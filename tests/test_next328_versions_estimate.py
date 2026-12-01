"""NEXT 328 (1 Dec, laptop scan QA): the versions stage was estimated at 60 s or 120 s and took about 173 to 196 s on every
recorded run under `scale` (one nmap -sV call per host, 16 slots). The stage ends when its slowest call ends, and one call
over a service that answers no probe walks every -sV probe: about 2.5 to 3 minutes for that host alone, whatever the host
count. The old model, ceil(hosts / slots) x 60 s, charged a minute per wave, so a run of 4 or 30 hosts read 60 s or 120 s.
Now the per-host path costs at least one such slow call (VERSIONS_SLOWEST_CALL_S); from 64 hosts at 16 slots the waves
already cost more, so large networks keep the spec 6.7 figure. The one-call path (slots <= 1) is unchanged.

Recorded numbers only (no addresses, names or run ids): hosts probed, actual_s, the old estimate_s."""
import math
from dataclasses import replace

from scanengine.estimate import VERSIONS_S_PER_CALL, VERSIONS_SLOWEST_CALL_S, estimate, over_twice
from scanengine.intensity import SCALE, TODAY

# (hosts probed, actual_s, old estimate_s): every run under `scale` with a recorded versions stage, 24 Nov to 1 Dec
RECORDED = [(22, 119, 120), (4, 173, 60), (4, 173, 60), (4, 173, 60), (4, 174, 60), (4, 173, 60), (21, 175, 120),
            (25, 180, 120), (21, 180, 120), (25, 180, 120), (2, 26, 60), (4, 188, 60), (4, 189, 60), (19, 187, 120),
            (29, 196, 120), (30, 196, 120), (4, 173, 60)]


def test_the_old_model_is_what_the_runs_recorded():
    for hosts, _actual, old in RECORDED:
        assert math.ceil(hosts / 16) * VERSIONS_S_PER_CALL == old


def test_no_recorded_run_is_over_twice_or_far_under():
    flagged_before = sum(over_twice(old, actual) for _h, actual, old in RECORDED)
    assert flagged_before == 8                                      # 8 of 17 flagged over twice
    assert sum(actual > old for _h, actual, old in RECORDED) == 15  # the QA's "every run": under on all but 2
    for hosts, actual, _old in RECORDED:
        est = estimate("versions", {"hosts": hosts}, SCALE)
        assert not over_twice(est, actual), (hosts, actual, est)
    # the estimate covers every recorded run of 4 hosts or more (the 2-host run had no silent service)
    assert all(estimate("versions", {"hosts": h}, SCALE) >= a for h, a, _o in RECORDED if h >= 4)


def test_one_slow_call_is_the_floor_of_the_per_host_path():
    assert VERSIONS_SLOWEST_CALL_S == 200
    for hosts in (1, 4, 16, 30, 48):
        assert estimate("versions", {"hosts": hosts}, SCALE) == VERSIONS_SLOWEST_CALL_S
    # from 4 waves up the spec's per-wave minute is the larger figure: unchanged for large networks
    assert estimate("versions", {"hosts": 64}, SCALE) == 4 * VERSIONS_S_PER_CALL
    assert estimate("versions", {"hosts": 430}, SCALE) == math.ceil(430 / 16) * VERSIONS_S_PER_CALL   # spec 6.7, 27 min
    # fewer slots still cost more waves
    assert estimate("versions", {"hosts": 30}, replace(SCALE, versions_parallel=2)) == 15 * VERSIONS_S_PER_CALL


def test_the_one_call_path_is_unchanged():
    assert estimate("versions", {"hosts": 32}, TODAY) == 6 * 60 + 2
    assert estimate("versions", {"hosts": 2}, TODAY) == math.ceil(2 * (6 * 60 + 2) / 32)


def test_no_target_costs_nothing():
    """review 1d5d5621 F1: the stage ends at once with no target, so a floor there would make the time budget
    (pipeline._over_budget) skip it for nothing."""
    assert estimate("versions", {"hosts": 0}, SCALE) == 0                  # exact path
    assert estimate("versions", {"with_open": 0}, SCALE) == 0              # share path
    assert estimate("versions", {"with_open": 1}, SCALE) == VERSIONS_SLOWEST_CALL_S
    assert estimate("versions", {"hosts": 0}, TODAY) == 0                  # the one-call path, as before
