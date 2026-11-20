"""The guard's concurrency budget (scan-speed spec 6.1): how many calls of one tool family may run
at once, and which IPs the running calls of each family name.

A call takes a slot before its tool starts and gives it back when the tool ends, however it ends.
With no slot free it waits; it is never refused for that. It also waits while a running call of
its family names one of its IPs, so a device gets one call of a family at a time whatever order
the stages submit in ("one call per device at a time", review 2). Families are separate: a
running nmap call never holds up a nuclei call on the same IP.

An exclusive acquire (NMAP-1, ruling R17: the stage declares a call that runs alone) waits until
no call of its family is running, then holds every slot of the family: until it is released every
other acquire of that family waits, exclusive or not. There is no fairness rule: while an
exclusive call waits, shared calls of its family may keep being granted ahead of it. It works the
same for any family.

A wait ends three ways: a slot comes free (`acquire` returns the `Slot`), the deadline passes
(`Budget.Expired`; the guard passes the approved window's end), or `cancel_all` (Stop) wakes every
waiter with `Budget.Cancelled`, and every later `acquire` gets the same. One Condition guards all
of it. Nothing here writes the audit log or kills a tool: the guard does both, outside this lock.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable

# tool -> family. The families `intensity.slots_of` sizes, plus httpx; any tool not named here is
# its own family, and any family the budget is not given a count for has one slot.
FAMILY: dict[str, str] = {"nuclei": "nuclei", "nmap": "nmap", "testssl": "testssl",
                          "testssl-mass": "testssl", "naabu": "naabu", "httpx": "httpx"}


@dataclass(frozen=True)
class Slot:
    family: str
    index: int          # which of the family's slots, 0 .. slots - 1
    ips: frozenset[str]
    concurrent: int     # calls of the family running once this one had its slot, itself included


class Budget:
    class Expired(Exception):
        """The deadline passed before a slot came free."""

    class Cancelled(Exception):
        """The run was stopped: no slot will be handed out again."""

    def __init__(self, slots: dict[str, int], clock: Callable[[], float] = time.monotonic):
        self._slots = dict(slots)
        self._clock = clock                       # what a deadline is measured on
        self._cond = threading.Condition()
        self._held: dict[str, dict[int, Slot]] = {}
        self._exclusive: dict[str, Slot] = {}     # family -> the exclusive call holding all of it
        self._cancelled = False

    def acquire(self, family: str, ips: frozenset[str], deadline: float | None,
                exclusive: bool = False) -> Slot:
        """Wait until the family has a slot free and none of its running calls names any of
        `ips`, then take it. With `exclusive`, wait until no call of the family is running and
        take every slot (the Slot says index 0, concurrent 1). Raises Expired once `deadline` (on
        the budget's clock) passes first, Cancelled after cancel_all."""
        size = self._slots.get(family, 1)
        with self._cond:
            held = self._held.setdefault(family, {})
            while True:
                if self._cancelled:
                    raise Budget.Cancelled("run was stopped")
                if exclusive:
                    if not held:
                        slot = Slot(family, 0, ips, 1)
                        held[0] = slot
                        self._exclusive[family] = slot
                        return slot
                elif family not in self._exclusive and len(held) < size \
                        and not any(ips & s.ips for s in held.values()):
                    index = min(set(range(size)) - set(held))
                    slot = Slot(family, index, ips, len(held) + 1)
                    held[index] = slot
                    return slot
                if deadline is None:
                    self._cond.wait()
                    continue
                left = deadline - self._clock()
                if left <= 0:
                    raise Budget.Expired(f"no {family} slot before the deadline")
                self._cond.wait(left)

    def release(self, slot: Slot) -> None:
        """Give the slot back and wake the waiters. A slot no longer held (released already, its
        index since handed to another call) frees nothing."""
        with self._cond:
            held = self._held.get(slot.family, {})
            if held.get(slot.index) is slot:
                del held[slot.index]
                if self._exclusive.get(slot.family) is slot:
                    del self._exclusive[slot.family]
                self._cond.notify_all()

    def running(self, family: str) -> int:
        with self._cond:
            return len(self._held.get(family, {}))

    def cancel_all(self) -> None:
        """Stop: wake every waiter with Cancelled, and refuse every later acquire."""
        with self._cond:
            self._cancelled = True
            self._cond.notify_all()
