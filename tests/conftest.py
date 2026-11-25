"""Suite-wide isolation: no test reads the machine's real vulnerability KB; no test starts the real
scan engine (only the fakes, P3-C2-25N); and every call a
FakeGuard records is one the real allow-only grammar takes (the hooks at the end).

The vulns step (scanengine/vulns.py) defaults to ~/.local/share/scan-console/vulnkb.sqlite; every
test gets SCAN_VULNKB pointed at a path that does not exist, so a rebuild, an import or a pipeline
run skips the step unless the test builds a synthetic KB and points SCAN_VULNKB (or ctx.vulnkb) at it.
"""
import subprocess

import pytest


@pytest.fixture
def host_backstop(monkeypatch):
    """Backstop under every fixture that fakes the host: a reader that bound `hostnet.run` at import
    still ends in `hostnet.subprocess.run`, which logs and raises here; teardown asserts the log is
    empty. Returns the log (a test that makes a call on purpose clears it)."""
    from scanengine import hostnet
    calls = []

    class _NoSubprocess:
        def __getattr__(self, name):
            return getattr(subprocess, name)

        def run(self, argv, *a, **k):
            calls.append(argv)
            raise AssertionError(f"a test ran a host command: {argv}")
    monkeypatch.setattr(hostnet, "subprocess", _NoSubprocess())
    yield calls
    assert calls == [], f"{len(calls)} host calls: {calls}"


@pytest.fixture(autouse=True)
def _stub_outside_fetch(monkeypatch, tmp_path_factory):
    """NEXT 110: the guard asks for the whole-tree exclusion list on every nuclei call; walking 14 000 templates in each test
    would be slow and would read the host. Tests get the pinned floor; tests/test_outside_fetch.py uses the real function."""
    from scanengine import outside_fetch
    from scanengine.nuclei_pass_a import OUTSIDE_FETCH_TEMPLATES

    calls = []

    def stub(templates_dir, cache_dir=None):
        calls.append(templates_dir)                # tests can see which tree the guard asked about
        f = tmp_path_factory.getbasetemp() / "outside-fetch-stub.list"
        f.write_text("".join(f"{rel}\n" for rel in OUTSIDE_FETCH_TEMPLATES))
        return f
    stub.calls = calls
    monkeypatch.setattr(outside_fetch, "exclusion_file", stub)


@pytest.fixture(autouse=True)
def _no_real_vulnkb(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path_factory.getbasetemp() / "no-real-vulnkb.sqlite"))


REAL_ENGINE_REFUSED = "tests never launch the real engine (P3-C2-25N)"


@pytest.fixture(autouse=True)
def _fakes_only(monkeypatch):
    """No test starts the real scan engine (P3-C2-25N): every child process a test starts goes
    through Popen._execute_child (subprocess.run, check_output and asyncio's subprocesses too), and
    one whose argv is the engine's (`-m scanengine.cli`, the `scan run|quickstart` console script,
    app.quickstart_launch.is_engine_argv) is refused before it exists, unless argv[1] is one of the
    repo's fakes (tests/fake_quickstart.py, tests/fake_engine.py). A shell command gets no fake
    pass: `fake …; real …` is one string. Popen itself stays the class, so isinstance and
    subclasses keep working."""
    import inspect
    import os
    import shlex
    import subprocess
    from app.quickstart_launch import is_engine_argv, is_test_fake_argv

    original = subprocess.Popen._execute_child
    signature = inspect.signature(original)

    def guarded(self, args, *rest, **kwargs):
        bound = signature.bind(self, args, *rest, **kwargs).arguments
        shell, cwd = bound.get("shell", False), bound.get("cwd")
        if isinstance(args, (str, bytes, os.PathLike)):
            argv = [os.fsdecode(args)]
        else:
            args = list(args)                        # an iterator is read once, here and below alike
            argv = [os.fsdecode(a) if isinstance(a, (str, bytes, os.PathLike)) else str(a) for a in args]
        if shell:                                    # the shell reads it as words: so does the check
            text = " ".join(argv)
            try:
                argv = shlex.split(text)
            except ValueError:                       # an unbalanced quote: still look at the words
                argv = text.split()
        child_cwd = None if cwd is None else os.fsdecode(cwd)
        if is_engine_argv(argv) and (shell or not is_test_fake_argv(argv, cwd=child_cwd)):
            raise RuntimeError(REAL_ENGINE_REFUSED)
        return original(self, args, *rest, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "_execute_child", guarded)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_setup(item):
    """Forget any FakeGuard a previous test left behind, before this test's fixtures run (so a
    guard a fixture builds is still checked when the test body uses it)."""
    from helpers import fake_guard_refusals
    fake_guard_refusals()
    return (yield)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """Fail a test whose FakeGuard recorded a call the real allow-only grammar would refuse
    (TEST1, architect review 20 Nov). The fake records the refusal instead of raising it into the
    stage (a stage that catches Refused would hide it); this is where it becomes a failure, with
    every refused call and the grammar's reason. A test whose argv is invalid on purpose builds
    its guard with `FakeGuard(..., vet=False)` and says why. A test that already failed keeps its
    own error: the refusals are drained and dropped with it."""
    from helpers import fake_guard_refusals
    result = yield
    refused = fake_guard_refusals()
    if refused:
        raise AssertionError("FakeGuard recorded call(s) the real guard would refuse "
                             "(tests/helpers.py FakeGuard; vet=False opts out):\n  "
                             + "\n  ".join(refused))
    return result
