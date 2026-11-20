"""The guard's concurrency budget (scan-speed spec 6.1): slots per tool family, and a per-IP ledger
so one device never gets two calls of a family at once. Threads and short real waits only."""
import threading
import time
from dataclasses import replace

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from scanengine.budget import FAMILY, Budget, Slot
from scanengine.intensity import SCALE, slots_of

A, B = frozenset({"192.0.2.5"}), frozenset({"192.0.2.6"})


def waiter(budget, family, ips, deadline=None):
    """Start a thread that acquires (and holds) a slot; returns (thread, box with slot or error)."""
    box = {}

    def run():
        try:
            box["slot"] = budget.acquire(family, ips, deadline)
        except Exception as exc:          # Expired / Cancelled, handed to the test
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


def test_family_names():
    assert FAMILY["testssl"] == FAMILY["testssl-mass"] == "testssl"
    assert {FAMILY[t] for t in ("nuclei", "nmap", "naabu", "httpx")} == {
        "nuclei", "nmap", "naabu", "httpx"}


def test_slots_bound_concurrency():
    budget = Budget({"nuclei": 3})
    seen, lock = [], threading.Lock()

    def call(i):
        slot = budget.acquire("nuclei", frozenset({f"192.0.2.{i + 1}"}), None)
        with lock:
            seen.append(budget.running("nuclei"))
        time.sleep(0.02)
        budget.release(slot)

    threads = [threading.Thread(target=call, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    assert len(seen) == 10 and max(seen) <= 3
    assert budget.running("nuclei") == 0


def test_slot_says_which_of_n_and_how_many_ran():
    budget = Budget({"nuclei": 2})
    first = budget.acquire("nuclei", A, None)
    second = budget.acquire("nuclei", B, None)
    assert (first.index, first.concurrent, second.index, second.concurrent) == (0, 1, 1, 2)
    assert second == Slot("nuclei", 1, B, 2)
    budget.release(first)
    third = budget.acquire("nuclei", A, None)           # the freed slot is the one handed out
    assert (third.index, third.concurrent) == (0, 2)


def test_a_family_not_named_has_one_slot():
    budget = Budget({"nuclei": 4})
    budget.acquire("ping", A, None)
    with pytest.raises(Budget.Expired):
        budget.acquire("ping", B, time.monotonic() + 0.05)
    budget.acquire("nuclei", A, None)                    # another family: its own slots and IPs


def test_same_ip_waits():
    budget = Budget({"nuclei": 2})
    held = budget.acquire("nuclei", A | B, None)
    t, box = waiter(budget, "nuclei", frozenset({"192.0.2.5"}))
    t.join(0.2)
    assert t.is_alive() and box == {}                    # a slot is free, but its IP is in flight
    budget.release(held)
    t.join(2)
    assert box["slot"].ips == A


def test_disjoint_ips_run_together():
    budget = Budget({"nuclei": 2})
    first = budget.acquire("nuclei", A, time.monotonic() + 0.5)
    second = budget.acquire("nuclei", B, time.monotonic() + 0.5)
    assert budget.running("nuclei") == 2 and {first.index, second.index} == {0, 1}


def test_deadline_expires():
    budget = Budget({"nuclei": 1})
    budget.acquire("nuclei", A, None)
    start = time.monotonic()
    with pytest.raises(Budget.Expired):
        budget.acquire("nuclei", B, time.monotonic() + 0.1)
    assert 0.1 <= time.monotonic() - start < 1.0
    assert budget.running("nuclei") == 1


def test_deadline_is_read_on_the_injected_clock():
    budget = Budget({"nuclei": 1}, clock=lambda: 500.0)
    budget.acquire("nuclei", A, None)
    start = time.monotonic()
    with pytest.raises(Budget.Expired):
        budget.acquire("nuclei", B, 500.0)               # already over on the budget's own clock
    assert time.monotonic() - start < 0.5


def test_cancel_all_wakes_waiters():
    budget = Budget({"nuclei": 1})
    budget.acquire("nuclei", A, None)
    waiters = [waiter(budget, "nuclei", B), waiter(budget, "nuclei", A, time.monotonic() + 60)]
    time.sleep(0.1)
    start = time.monotonic()
    budget.cancel_all()
    for t, box in waiters:
        t.join(0.5)
        assert not t.is_alive() and isinstance(box["error"], Budget.Cancelled)
    assert time.monotonic() - start < 0.5
    with pytest.raises(Budget.Cancelled):                # and nothing is granted after it
        budget.acquire("nmap", B, None)


def test_release_of_a_slot_no_longer_held_frees_nothing_else():
    budget = Budget({"nuclei": 1})
    old = budget.acquire("nuclei", A, None)
    budget.release(old)
    new = budget.acquire("nuclei", A, None)
    budget.release(old)                                  # a second release of the old one
    assert budget.running("nuclei") == 1
    budget.release(new)
    assert budget.running("nuclei") == 0


# FUZZ1 style (spec 7.2): random devices and hold times, the ledger checked at every acquire.
# Each running nuclei call's rate is web_rps // slots (the plan's rule; the guard injects it from
# Task 4 on), so the sum over the running calls stays under the scan-wide web_rps.
THREE = replace(SCALE, web_devices_parallel=3)


@settings(max_examples=40, deadline=None, database=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.integers(1, 5), st.floats(0, 0.01)), min_size=1, max_size=40))
def test_property_sum_of_rates_under_ceiling(calls):
    slots = slots_of(THREE, "nuclei")
    rate = THREE.web_rps // slots
    budget = Budget({"nuclei": slots})
    inflight, lock, errors = set(), threading.Lock(), []

    def call(device, hold):
        ip = f"192.0.2.{device}"
        slot = budget.acquire("nuclei", frozenset({ip}), None)
        with lock:                       # the snapshot: what was running when this one started
            if slot.concurrent * rate > THREE.web_rps or slot.concurrent > slots:
                errors.append(("over the ceiling", slot))
            if ip in inflight:
                errors.append(("two calls on one IP", slot))
            inflight.add(ip)
        time.sleep(hold)
        with lock:
            inflight.discard(ip)
        budget.release(slot)

    threads = [threading.Thread(target=call, args=c) for c in calls]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    assert errors == []
    assert budget.running("nuclei") == 0
