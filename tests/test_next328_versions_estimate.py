"""NEXT 328 (1 Dec, laptop scan QA): the versions stage was estimated at 60 s or 120 s and took about 173 to 196 s on every
recorded run under `scale` (one nmap -sV call per host, 16 slots). The stage ends when its slowest call ends, and one call
over a service that answers no probe walks every -sV probe: about 2.5 to 3 minutes for that host alone, whatever the host
count. The old model, ceil(hosts / slots) x 60 s, charged a minute per wave, so a run of 4 or 30 hosts read 60 s or 120 s.
Now the per-host path costs at least one such slow call (VERSIONS_SLOWEST_CALL_S); from 64 hosts at 16 slots the waves
already cost more, so large networks keep the spec 6.7 figure. NEXT 342 (328 review F4): the one-call path (slots <= 1,
`today`, opt-in) had the same gap (4 hosts read 46 s against the same ~3 minute slowest call), so it is floored the same
way; from 18 hosts its linear figure is larger and unchanged.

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


def test_the_one_call_path_is_floored_like_the_per_host_path():
    """NEXT 342: one nmap -sV call over a service that answers no probe takes about 3 minutes whatever the host count,
    so the exact hosts path costs at least one slow call; the linear figure takes over where it is larger."""
    assert VERSIONS_SLOWEST_CALL_S == 200
    for hosts in (1, 2, 4, 16, 17):                     # old linear figures 12, 23, 46, 181, 193
        assert estimate("versions", {"hosts": hosts}, TODAY) == VERSIONS_SLOWEST_CALL_S
    # from 18 hosts the one-call linear figure is the larger one: unchanged
    assert estimate("versions", {"hosts": 18}, TODAY) == math.ceil(18 * (6 * 60 + 2) / 32) == 204
    assert estimate("versions", {"hosts": 32}, TODAY) == 6 * 60 + 2
    assert estimate("versions", {"hosts": 64}, TODAY) == 2 * (6 * 60 + 2)


def test_the_one_call_share_path_is_floored_too():
    """NEXT 342: `with_open` times the spec 4 share (ceil(with_open x 430/700)) reaches the same one call."""
    for open_hosts in (1, 4, 10, 27):                   # 1, 3, 7, 17 version targets: linear 12..193 s
        assert estimate("versions", {"with_open": open_hosts}, TODAY) == VERSIONS_SLOWEST_CALL_S
    # 28 open hosts is 18 version targets (204 s): above the floor, the linear figure is unchanged
    assert estimate("versions", {"with_open": 28}, TODAY) == 204
    assert estimate("versions", {"with_open": 32}, TODAY) == 227
    assert estimate("versions", {"with_open": 54}, TODAY) == 385


def test_the_one_call_floor_changes_the_time_budget_and_the_report_flag():
    """NEXT 342: pipeline._over_budget reads estimate_s, so a tiny one-call run is skipped with less than one slow call
    left where the old 46 s figure would have started it and overrun; report.over_twice no longer flags a ~3 min run."""
    from scanengine.pipeline import _over_budget

    class _Guard:
        def window_left(self):
            return None

    est = estimate("versions", {"hosts": 4}, TODAY)
    assert est == 200
    assert _over_budget(est, 1000, 900, _Guard()) is not None          # 100 s left: skip
    assert _over_budget(est, 1000, 800, _Guard()) is None              # 200 s left: it fits
    old = math.ceil(4 * (6 * 60 + 2) / 32)
    assert old == 46 and _over_budget(old, 1000, 900, _Guard()) is None  # before: started with 100 s left
    assert over_twice(est, 173) is False
    assert over_twice(old, 173) is True


def test_no_target_costs_nothing():
    """review 1d5d5621 F1: the stage ends at once with no target, so a floor there would make the time budget
    (pipeline._over_budget) skip it for nothing."""
    assert estimate("versions", {"hosts": 0}, SCALE) == 0                  # exact path
    assert estimate("versions", {"with_open": 0}, SCALE) == 0              # share path
    assert estimate("versions", {"with_open": 1}, SCALE) == VERSIONS_SLOWEST_CALL_S
    assert estimate("versions", {"hosts": 0}, TODAY) == 0                  # one-call exact path
    assert estimate("versions", {"with_open": 0}, TODAY) == 0              # one-call share path
