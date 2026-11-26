"""Suite-wide isolation: no test reads the machine's real vulnerability KB; and every call a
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
        f.write_text(outside_fetch.render_list("0" * 20, OUTSIDE_FETCH_TEMPLATES, walked=len(OUTSIDE_FETCH_TEMPLATES)))
        return f
    stub.calls = calls
    monkeypatch.setattr(outside_fetch, "exclusion_file", stub)


@pytest.fixture(autouse=True)
def _no_real_vulnkb(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path_factory.getbasetemp() / "no-real-vulnkb.sqlite"))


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
