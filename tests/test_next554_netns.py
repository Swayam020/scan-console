"""NEXT 554: unit tests for tests/netns.py, the own-network-namespace preexec for the tests' engine-shaped plant.

no_net_child() gives a preexec_fn only when this process is root and a probe child could unshare its net namespace;
every other answer is None (the plant then runs in the host namespace, where coord/scan-procs.py counts it: a refusal,
the safe side). Each None path has its own test, and so does the fail-closed path (an unshare that fails in the child
means Popen raises and the command never runs). The live test runs on root only and fails, never skips, there.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import netns
import pytest

NETNS_LINK = re.compile(r"net:\[[0-9]+\]")


@pytest.fixture(autouse=True)
def fresh_probe():
    """Every test sees its own probe; none leaves a patched answer cached for the next."""
    netns.can_unshare.cache_clear()
    yield
    netns.can_unshare.cache_clear()


def _refuse(*_args) -> None:
    raise OSError(1, "unshare refused (test)")


def _raise(error):
    """An os.unshare stand-in that raises the given error: the forked child's first step then fails with it."""
    def raiser(_flags) -> None:
        raise error
    return raiser


def test_not_root_gives_none(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert netns.can_unshare() is False
    assert netns.no_net_child() is None


def test_no_os_unshare_gives_none(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delattr(os, "unshare", raising=False)
    assert netns.no_net_child() is None


def test_no_clone_newnet_gives_none(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delattr(os, "CLONE_NEWNET", raising=False)
    assert netns.no_net_child() is None


def test_probe_child_that_cannot_unshare_gives_none(monkeypatch):
    """Root, os.unshare present, but the probe child's unshare fails (no CAP_SYS_ADMIN, a seccomp filter): None."""
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "unshare", _refuse)       # the forked probe child inherits the patch
    assert netns.can_unshare() is False
    assert netns.no_net_child() is None


def test_probe_child_that_exits_nonzero_gives_none(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "unshare", lambda flags: None)
    monkeypatch.setattr(netns, "PROBE", [sys.executable, "-c", "raise SystemExit(3)"])
    assert netns.no_net_child() is None


def test_probe_that_cannot_start_gives_none(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "unshare", lambda flags: None)
    monkeypatch.setattr(netns, "PROBE", [str(Path(__file__).parent / "no-such-probe-554")])
    assert netns.no_net_child() is None


def test_probe_runs_once_per_process(monkeypatch):
    seen = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "unshare", lambda flags: None)
    real = subprocess.run
    monkeypatch.setattr(netns.subprocess, "run", lambda *a, **k: (seen.append(a), real(*a, **k))[1])
    first, second = netns.no_net_child(), netns.no_net_child()
    assert first is second is netns.enter_own_netns
    assert len(seen) == 1


def test_the_preexec_unshares_the_net_namespace_only(monkeypatch):
    """The preexec asks for CLONE_NEWNET and nothing else (no mount, pid or user namespace)."""
    asked = []
    monkeypatch.setattr(os, "unshare", asked.append)
    netns.enter_own_netns()
    assert asked == [os.CLONE_NEWNET]


def test_a_failing_unshare_in_the_child_means_the_command_never_runs(monkeypatch, tmp_path):
    """Fail closed: the probe said yes, the child's unshare fails anyway: Popen raises, the child's command never ran."""
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "unshare", lambda flags: None)   # the probe passes
    preexec = netns.no_net_child()
    assert preexec is netns.enter_own_netns
    monkeypatch.setattr(os, "unshare", _refuse)
    marker = tmp_path / "ran"
    with pytest.raises(subprocess.SubprocessError):
        subprocess.run([sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"], check=False, preexec_fn=preexec,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    assert not marker.exists()


def test_on_root_the_child_sits_in_its_own_namespace_with_lo_only():
    """Live, root only (fails, never skips, on root): a `sleep` started with the preexec has a net:[N] link that differs
    from /proc/1's and from this process's, and its net/dev names exactly one interface, lo."""
    if os.geteuid() != 0:
        pytest.skip("needs root: off root no_net_child() is None and the plant stays in the host namespace (counted)")
    preexec = netns.no_net_child()
    assert preexec is not None, "root, but no own net namespace: the plant would be counted as a real scan"
    proc = subprocess.Popen(["sleep", "30"], preexec_fn=preexec, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        theirs = os.readlink(f"/proc/{proc.pid}/ns/net")
        assert NETNS_LINK.fullmatch(theirs)
        assert theirs != os.readlink("/proc/1/ns/net")
        assert theirs != os.readlink(f"/proc/{os.getpid()}/ns/net")
        assert netdev_names(proc.pid) == ["lo"]
    finally:
        proc.kill()
        proc.wait(timeout=30)


class _NoStr(Exception):
    """An exception whose own __str__ raises (probe N1 of the 495a r2 review)."""

    def __str__(self) -> str:
        raise RuntimeError("__str__ itself raised")


@pytest.mark.parametrize("error, text", [
    (ValueError("boom"), "ValueError: boom"),
    (_NoStr("ignored"), "_NoStr"),
])
def test_a_raising_veth_child_body_exits_and_fails_the_parent_cleanly(monkeypatch, error, text):
    """NEXT 495a r3 minor 1 + nit 4: the forked child's FIRST step (its mount unshare, patched before the fork)
    raises — before any veth or mount work, no subprocess is stubbed — even with a __str__ that raises. It reports
    through the pipe, fails the parent with an AssertionError and exits 0, so nothing reaches pytest's own run."""
    monkeypatch.setattr(os, "unshare", _raise(error))

    with pytest.raises(AssertionError) as caught:
        netns.run_in_veth(lambda: None, timeout=30)
    assert f"the veth child failed: {text}" in str(caught.value)
    # NIT 4: the child exited 0 and its own pytest notes reach nobody; a note here means it ran on inside the parent
    assert not getattr(caught.value, "__notes__", None)


def netdev_names(pid: int) -> list[str]:
    """The interface names of /proc/<pid>/net/dev (two header lines, then `name: counters` per interface)."""
    lines = Path(f"/proc/{pid}/net/dev").read_text().splitlines()
    assert lines[0].startswith("Inter-|") and lines[1].startswith(" face |")
    return [line.split(":", 1)[0].strip() for line in lines[2:]]
