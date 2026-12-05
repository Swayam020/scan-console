"""tests/netns.py: a network namespace of its own for the tests' engine-shaped plant (NEXT 554). Not a test, not shipped.

coord/scan-procs.py, the "a real scan runs?" check of coord/suite.sh and kb-refresh, counts any live `python …/scan run …`.
Plants.script_form (tests/test_manager_quickstart.py) starts exactly that shape (tests/fake_engine.py through a symlink
named `scan`), so a suite or kb-refresh refused while another suite ran it. scan-procs.py skips an engine shape only when
it sits in another net namespace whose one interface is lo (NEXT 471); no_net_child() puts the plant there.

no_net_child() returns a preexec_fn that calls os.unshare(os.CLONE_NEWNET) in the child (after fork, before exec) when this
process is root (euid 0), os.unshare and os.CLONE_NEWNET exist, and a probe child started the same way exited 0. The probe
runs once per process. Every other answer is None: the plant then runs as before, in the host namespace, where
scan-procs.py counts it (a refusal, the safe direction). Fail closed: an unshare that fails in the child raises there, so
Popen raises and the command never runs. The new namespace holds only lo (down); the fake engine needs no network.
Tests: tests/test_next554_netns.py (this module), tests/test_manager_quickstart.py (the plant; on root it fails, never
skips, when the namespace did not take)."""
import functools
import os
import subprocess
import sys

PROBE = [sys.executable, "-c", "pass"]               # what the probe child runs once it is in its own namespace
PROBE_TIMEOUT = 30


def enter_own_netns() -> None:
    """The preexec_fn: this (child) process leaves its parent's net namespace for a new, empty one."""
    os.unshare(os.CLONE_NEWNET)


@functools.cache
def can_unshare() -> bool:
    """True only when root and a probe child started with enter_own_netns() ran and exited 0."""
    if os.geteuid() != 0 or not hasattr(os, "unshare") or not hasattr(os, "CLONE_NEWNET"):
        return False
    try:
        probe = subprocess.run(PROBE, check=False, preexec_fn=enter_own_netns, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=PROBE_TIMEOUT)
    except (OSError, subprocess.SubprocessError):  # the unshare raised in the child, no probe binary, a timeout
        return False
    return probe.returncode == 0


def no_net_child():
    """A preexec_fn for Popen that runs the child in a net namespace of its own; None when that cannot be done here."""
    return enter_own_netns if can_unshare() else None
