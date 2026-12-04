"""The guard's concurrency budget (scan-speed spec 6.1): slots per tool family, and a per-IP ledger
so one device never gets two calls of a family at once. Threads and short real waits only."""
import threading
import time
from dataclasses import replace

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from helpers import await_waiters, budget_waiters, join_all
from scanengine.budget import FAMILY, Budget, Slot
from scanengine.intensity import SCALE, nmap_lone_rate, nmap_max_rate, slots_of

A, B = frozenset({"192.0.2.5"}), frozenset({"192.0.2.6"})

# A finish-join is generous (60 s): join returns as soon as the thread ends, so a green run
# costs nothing extra, while 2-5 s flaked under suite load (lessons-log 1 Dec, ui-3; NEXT 543).
WAIT_S = 60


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

    threads = [threading.Thread(target=call, args=(i,), daemon=True) for i in range(10)]
    for t in threads:
        t.start()
    join_all(threads, WAIT_S)                            # one deadline for the lot (NEXT 551)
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
    t.join(WAIT_S)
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
    waiting = budget_waiters(budget)
    waiters = [waiter(budget, "nuclei", B),
               waiter(budget, "nuclei", A, time.monotonic() + 10 * WAIT_S)]
    await_waiters(waiting, [t for t, _ in waiters], WAIT_S)   # both in cond.wait (NEXT 551: a gate, not a sleep)
    start = time.monotonic()
    budget.cancel_all()
    for t, box in waiters:
        t.join(WAIT_S)                                   # finish-join: see WAIT_S
        assert not t.is_alive() and isinstance(box["error"], Budget.Cancelled)
    # the joins catch a lost wakeup and a notify() of one waiter (NEXT 551); this bound is only "not by a poll or a
    # deadline", and was 0.5 s (it flaked under suite load)
    assert time.monotonic() - start < 10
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

    threads = [threading.Thread(target=call, args=c, daemon=True) for c in calls]
    for t in threads:
        t.start()
    join_all(threads, WAIT_S)                            # one deadline per example, not 60 s per thread (NEXT 551)
    assert errors == []
    assert budget.running("nuclei") == 0


# --- an exclusive call holds every slot of its family (NMAP-1, ruling R17) ----------------------
def exclusive_waiter(budget, family, ips, deadline=None):
    box = {}

    def run():
        try:
            box["slot"] = budget.acquire(family, ips, deadline, exclusive=True)
        except Exception as exc:          # Expired / Cancelled, handed to the test
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


def test_exclusive_waits_for_running_calls():
    budget = Budget({"nmap": 4})
    running = budget.acquire("nmap", A, None)
    t, box = exclusive_waiter(budget, "nmap", B)
    t.join(0.2)
    assert t.is_alive() and box == {}                    # three slots free, one call running
    # no fairness rule: a shared call is still granted while the exclusive one waits
    other = budget.acquire("nmap", frozenset({"192.0.2.7"}), time.monotonic() + 0.5)
    budget.release(running)
    t.join(0.2)
    assert t.is_alive() and box == {}
    budget.release(other)
    t.join(WAIT_S)
    assert box["slot"] == Slot("nmap", 0, B, 1)          # index 0, alone
    assert budget.running("nmap") == 1


def test_exclusive_blocks_new_calls_until_release():
    budget = Budget({"nmap": 4})
    lone = budget.acquire("nmap", A, None, exclusive=True)
    assert (lone.index, lone.concurrent) == (0, 1)
    shared_t, shared = waiter(budget, "nmap", B)         # another device, three slots "free"
    lone_t, second = exclusive_waiter(budget, "nmap", frozenset({"192.0.2.7"}))
    shared_t.join(0.2)
    lone_t.join(0.01)
    assert shared_t.is_alive() and lone_t.is_alive() and shared == {} and second == {}
    budget.acquire("nuclei", A, time.monotonic() + 0.5)  # another family is not held up
    budget.release(lone)
    end = time.monotonic() + WAIT_S                     # a deadline for the first grant, was 2 s (NEXT 551)
    while "slot" not in shared and "slot" not in second and time.monotonic() < end:
        time.sleep(0.01)
    time.sleep(0.1)                                      # room for a wrong second grant to show
    granted = [box["slot"] for box in (shared, second) if "slot" in box]
    assert len(granted) == 1                             # one went; the other waits for it
    budget.release(granted[0])
    shared_t.join(WAIT_S)
    lone_t.join(WAIT_S)
    assert "slot" in shared and "slot" in second


def test_cancel_all_wakes_exclusive_waiter():
    budget = Budget({"nmap": 4})
    running = budget.acquire("nmap", A, None)
    waiting = budget_waiters(budget)
    t, box = exclusive_waiter(budget, "nmap", B, time.monotonic() + 10 * WAIT_S)
    await_waiters(waiting, [t], WAIT_S)                  # in cond.wait (NEXT 551: a gate, not a sleep)
    budget.cancel_all()
    t.join(WAIT_S)
    assert not t.is_alive() and isinstance(box["error"], Budget.Cancelled)
    with pytest.raises(Budget.Cancelled):
        budget.acquire("nmap", B, None, exclusive=True)
    budget.release(running)


def test_cancel_all_wakes_a_call_waiting_behind_an_exclusive_one():
    budget = Budget({"nmap": 4})
    budget.acquire("nmap", A, None, exclusive=True)
    waiting = budget_waiters(budget)
    t, box = waiter(budget, "nmap", B)
    await_waiters(waiting, [t], WAIT_S)                  # in cond.wait (NEXT 551: a gate, not a sleep)
    budget.cancel_all()
    t.join(WAIT_S)                       # finish-join: see WAIT_S
    assert not t.is_alive() and isinstance(box["error"], Budget.Cancelled)


def test_deadline_expires_for_exclusive():
    budget = Budget({"nmap": 4})
    budget.acquire("nmap", A, None)
    start = time.monotonic()
    with pytest.raises(Budget.Expired):
        budget.acquire("nmap", B, time.monotonic() + 0.1, exclusive=True)
    assert 0.1 <= time.monotonic() - start < 1.0
    assert budget.running("nmap") == 1


def test_deadline_expires_behind_an_exclusive_call():
    budget = Budget({"nmap": 4})
    lone = budget.acquire("nmap", A, None, exclusive=True)
    with pytest.raises(Budget.Expired):
        budget.acquire("nmap", B, time.monotonic() + 0.1)
    budget.release(lone)
    assert budget.running("nmap") == 0
    budget.acquire("nmap", B, time.monotonic() + 0.5)    # the release freed every slot


def test_exclusive_release_of_a_slot_no_longer_held_frees_nothing_else():
    budget = Budget({"nmap": 4})
    old = budget.acquire("nmap", A, None, exclusive=True)
    budget.release(old)
    new = budget.acquire("nmap", A, None, exclusive=True)
    budget.release(old)                                  # a second release of the old one
    with pytest.raises(Budget.Expired):
        budget.acquire("nmap", B, time.monotonic() + 0.05)
    budget.release(new)
    assert budget.running("nmap") == 0


# Random interleavings of shared and exclusive nmap calls at their real per-call rates (scale): a
# shared call gets nmap_max_rate, an exclusive one nmap_lone_rate; the rates of the calls running
# at any moment never add up to more than the scan-wide port_rate.
@settings(max_examples=40, deadline=None, database=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.booleans(), st.integers(0, 255), st.integers(1, 256),
                          st.floats(0, 0.01)), min_size=1, max_size=40))
def test_property_sum_of_nmap_rates_never_above_port_rate(calls):
    budget = Budget({"nmap": slots_of(SCALE, "nmap")})
    running, lock, errors = {}, threading.Lock(), []

    def call(n, exclusive, first, hosts, hold):
        ips = frozenset(f"192.0.2.{(first + k) % 256}" for k in range(hosts))
        rate = (nmap_lone_rate if exclusive else nmap_max_rate)(SCALE, len(ips))
        slot = budget.acquire("nmap", ips, None, exclusive=exclusive)
        with lock:
            running[n] = rate
            if sum(running.values()) > SCALE.port_rate:
                errors.append(("over port_rate", dict(running)))
        time.sleep(hold)
        with lock:
            del running[n]
        budget.release(slot)

    threads = [threading.Thread(target=call, args=(n, *c), daemon=True) for n, c in enumerate(calls)]
    for t in threads:
        t.start()
    join_all(threads, WAIT_S)                            # one deadline per example; was join(10) each (NEXT 551)
    assert errors == []
    assert budget.running("nmap") == 0
