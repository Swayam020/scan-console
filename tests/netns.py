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
skips, when the namespace did not take).

NEXT 495a (§11.5 test 5): the passive listener's real-capture test needs a link of its own. run_in_veth() forks a child
that unshares CLONE_NEWNET and builds a veth pair inside it (both ends only there), runs the caller's function in that
namespace, and returns its result. The pair is ve0 (the listener end: no address, every frame injected for the capture
arrives here) and ve1 (the peer: frames are sent from it). IPv6 is off on both ends through the namespace's sysctl, so
the kernel makes no IPv6 noise; the listener end is never given an address, so it cannot send. No frame touches a real
interface. Nothing here decides skip-vs-fail: callers ask veth_skip_reason() first (not root, no unshare, or a missing
binary is a skip with that reason); once the namespace can be made, a failure to make it raises."""
import functools
import os
import pickle
import select
import signal
import subprocess
import sys
import time
import warnings

PROBE = [sys.executable, "-c", "pass"]               # what the probe child runs once it is in its own namespace
PROBE_TIMEOUT = 30
VETH_TIMEOUT = 180
REAP_WAIT_S = 2.0                                    # how long _reap gives a finished child to exit on its own
LISTENER_END = "ve0"                                 # the interface the listener's tcpdump captures on: no address
PEER_END = "ve1"                                     # the other end: the test sends every frame from here
LISTENER_MAC = "00:00:5e:00:53:a0"                   # RFC 7042 (the spec's fixture range)
PEER_MAC = "00:00:5e:00:53:a1"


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


# --- NEXT 495a: the veth pair inside a private namespace (§11.5 test 5) --------------------------------------

def _ip(*args: str) -> None:
    subprocess.run(["ip", *args], check=True, capture_output=True, text=True)


def make_veth_pair() -> None:
    """Create ve0/ve1 in THIS process's namespace, with the fixture MACs, IPv6 off on both ends, both up, and no
    address on the listener end. Run only after unshare(CLONE_NEWNET): both ends then live here only."""
    _ip("link", "add", LISTENER_END, "type", "veth", "peer", "name", PEER_END)
    _ip("link", "set", "dev", LISTENER_END, "address", LISTENER_MAC)
    _ip("link", "set", "dev", PEER_END, "address", PEER_MAC)
    for name in (LISTENER_END, PEER_END):
        with open(f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6", "w") as sysctl:
            sysctl.write("1")
    _ip("link", "set", "dev", LISTENER_END, "up")
    _ip("link", "set", "dev", PEER_END, "up")


def veth_skip_reason() -> str | None:
    """Why this host cannot run the veth test, or None. Only the spec's three skip causes: not root, no unshare, or a
    missing binary (r2 F21: a missing `ip` is not a fourth skip: on root it fails the test when the pair is built)."""
    if os.geteuid() != 0:
        return "the veth test needs root (a private network namespace and a raw socket)"
    if not hasattr(os, "unshare") or not hasattr(os, "CLONE_NEWNET"):
        return "this Python has no os.unshare/os.CLONE_NEWNET"
    from scanengine.guard import LISTEN_BIN, LISTEN_TIMEOUT_BIN
    missing = [path for path in (LISTEN_BIN, LISTEN_TIMEOUT_BIN) if not os.access(path, os.X_OK)]
    if missing:
        return f"the listener's binaries are not here: {', '.join(missing)}"
    return None


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _reap(pid: int, *, natural_wait: float = REAP_WAIT_S) -> int | None:
    """Give the child natural_wait s to exit on its own (WNOHANG polls: r3 nit 5, so fn's own return path ends it),
    SIGKILL a live one, and reap it either way. Return its status as os.waitstatus_to_exitcode sees it (negative
    when a signal ended it), or None when it can no longer be waited on."""
    status = None
    end = time.monotonic() + natural_wait
    while status is None:
        try:
            done, seen = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if done == pid:
            status = seen
            break
        if time.monotonic() >= end:
            break
        time.sleep(0.02)
    if status is None:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:          # already gone: the blocking wait below still reaps the zombie
            pass
        try:
            done, status = os.waitpid(pid, 0)
        except ChildProcessError:
            return None
        if done != pid:
            return None
    try:
        return os.waitstatus_to_exitcode(status)
    except ValueError:                      # not a wait status: nothing trustworthy to report
        return None


def _describe(exc: BaseException) -> str:
    """The child's failure as one line, built so it can never raise: a str() that raises (probe N1) falls back to
    the type name alone."""
    name = type(exc).__name__
    try:
        text = str(exc)
    except BaseException:  # noqa: BLE001  # an exception's own __str__ raised: only the type name is safe
        return name
    return f"{name}: {text}" if text else name


def _child_report(fn) -> bytes:
    """The child's whole work as the one pickle it sends: an exception anywhere in the body is an ("error", text)
    report, so nothing ordinary escapes the child body; run_in_veth's finally ends the child regardless."""
    try:
        os.unshare(os.CLONE_NEWNS)       # a private mount namespace: the fresh sysfs below is this child's only
        subprocess.run(["mount", "--make-rprivate", "/"], check=True, capture_output=True, text=True)
        os.unshare(os.CLONE_NEWNET)
        # this host's /sys is not filtered by the reader's net namespace, so the guard's /sys/class/net link
        # check would see the host's NICs. A sysfs mounted after the unshare shows this namespace's links.
        subprocess.run(["mount", "-t", "sysfs", "sysfs", "/sys"], check=True, capture_output=True, text=True)
        make_veth_pair()
        return pickle.dumps(("ok", fn()))
    except BaseException as exc:  # noqa: BLE001  # every failure is the test's, reported with its own words
        return pickle.dumps(("error", _describe(exc)))


def run_in_veth(fn, *, timeout: float = VETH_TIMEOUT):
    """Run fn() in a forked child that unshares CLONE_NEWNET and builds the ve0/ve1 pair there; return fn's result.

    The child is a fork (no exec), so fn may close over the test's own helpers. Its result crosses a pipe, so it must
    be picklable. A namespace or pair that cannot be made raises AssertionError: on root with unshare the spec fails,
    never skips. Callers ask veth_skip_reason() first. (r2: os.fork rather than multiprocessing, tests/test_tests_lint.py.
    r3 nit 4: the whole child body ends in os._exit inside finally, so no exception or return can reach pytest.)"""
    read_end, write_end = os.pipe()
    with warnings.catch_warnings():              # r3 nit 7: only Python's own multi-threaded-fork warning, nothing else
        warnings.filterwarnings("ignore", category=DeprecationWarning, message=r".*\bfork\(\)\b.*")
        pid = os.fork()
    if pid == 0:                                 # the child: report once, then os._exit (never pytest's teardown)
        try:
            os.close(read_end)
            data = _child_report(fn)
            try:
                _write_all(write_end, data)
            except OSError:              # the read end is gone; nothing left to report to
                pass
            finally:
                try:
                    os.close(write_end)
                except OSError:
                    pass
        finally:
            os._exit(0)
    os.close(write_end)
    try:
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([read_end], [], [], left)[0]:
                raise AssertionError(f"the veth child did not finish in {timeout:.0f} s")
            chunk = os.read(read_end, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        if not chunks:
            raise AssertionError("the veth child died without a result")
        status, payload = pickle.loads(b"".join(chunks))
        if status != "ok":
            raise AssertionError(f"the veth child failed: {payload}")
        return payload
    finally:
        os.close(read_end)
        code = _reap(pid)
        if code != 0:
            # r3 nit 5: the child ends with os._exit(0) on every ordinary path; anything else is this test's failure.
            if code is None:
                bad = "the veth child's exit status could not be read"
            elif code < 0:
                bad = f"the veth child was killed by signal {-code}"
            else:
                bad = f"the veth child did not exit 0: exit {code}"
            in_flight = sys.exc_info()[1]
            if in_flight is None:
                raise AssertionError(bad)
            in_flight.add_note(bad)              # keep the first failure; note the bad exit in its traceback
