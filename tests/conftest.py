"""Suite-wide isolation: no test reads the machine's real vulnerability KB; no test starts the real
scan engine (only the fakes, P3-C2-25N); and every call a
FakeGuard records is one the real allow-only grammar takes (the hooks at the end).

The vulns step (scanengine/vulns.py) defaults to ~/.local/share/scan-console/vulnkb.sqlite; every
test gets SCAN_VULNKB pointed at a path that does not exist, so a rebuild, an import or a pipeline
run skips the step unless the test builds a synthetic KB and points SCAN_VULNKB (or ctx.vulnkb) at it.
"""
import os
import subprocess
import threading

import pytest

import fake_reaper                     # NEXT 384(a): imported here, not in the fixture, so its real os/time calls are bound first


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
def _no_impacket_python_override(monkeypatch):
    """Task 6 (review F10): SCAN_IMPACKET_PYTHON is a deployment's override for the reader's
    interpreter; the machine's own value must never decide what the suite sees."""
    monkeypatch.delenv("SCAN_IMPACKET_PYTHON", raising=False)


@pytest.fixture(autouse=True)
def _stub_outside_fetch(monkeypatch, tmp_path_factory):
    """NEXT 110: the guard asks for the whole-tree exclusion list on every nuclei call; walking 14 000 templates in each test
    would be slow and would read the host. Tests get the pinned floor; tests/test_outside_fetch.py uses the real function."""
    from scanengine import outside_fetch, template_safety
    from scanengine.nuclei_pass_a import OUTSIDE_FETCH_TEMPLATES

    calls = []

    def stub(templates_dir, cache_dir=None):
        calls.append(templates_dir)                # tests can see which tree the guard asked about
        f = tmp_path_factory.getbasetemp() / "outside-fetch-stub.list"
        denied = template_safety.denied()
        floor = sorted({*OUTSIDE_FETCH_TEMPLATES, *denied})                     # NEXT 352: the denylist is floor too
        text = outside_fetch.render_list("0" * 20, floor, walked=len(floor), safety={"denied": len(denied),
                                                                                    "flagged": len(denied)})
        # NEXT 200: one shared file, many xdist readers: a plain write_text truncates first and a parallel nuclei call
        # read it half-written ("no valid header"). Write a private temp file and rename it over (atomic on POSIX).
        tmp = f.with_name(f"{f.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(text)
        os.replace(tmp, f)
        return f
    stub.calls = calls
    monkeypatch.setattr(outside_fetch, "exclusion_file", stub)


@pytest.fixture(autouse=True)
def _no_configured_chrome(monkeypatch, tmp_path_factory):
    """NEXT 438 / 443: a test finds no browser through the report config unless it points
    report.CHROME_CONFIG / CHROME_LOCAL_CONFIG at its own files (a real-print test still takes
    CHROME_PATH by hand, as before). The local override is stubbed too, or a machine with
    config/report.local.yml would leak its browser into the suite."""
    from scanengine import report
    base = tmp_path_factory.getbasetemp()
    monkeypatch.setattr(report, "CHROME_CONFIG", base / "no-report-config.yml")
    monkeypatch.setattr(report, "CHROME_LOCAL_CONFIG", base / "no-report-local.yml")


@pytest.fixture(autouse=True)
def _no_real_links(monkeypatch):
    """NEXT 434: `scan run` and the console read this machine's links (run.attached_links) beside local_ips, which
    tests fake; without this every such test would read the real host. Tests get no links unless they set their own
    (tests/test_next434_link_edges.py); run.attached_links itself is tested with a fake `ip`."""
    from scanengine import cli
    monkeypatch.setattr(cli, "attached_links", lambda: ())
    monkeypatch.setattr("app.web_scans.attached_links", lambda: ())


@pytest.fixture(autouse=True)
def _no_real_vulnkb(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path_factory.getbasetemp() / "no-real-vulnkb.sqlite"))


@pytest.fixture(autouse=True)
def _signal_handlers_back():
    """NEXT 294: TERM, INT and HUP are put back after every test. render_kit.main() run in-process (test_render_kit_root_cleanup)
    left TERM and INT at SIG_IGN, which every later child of that xdist worker inherits, and bash cannot trap a signal ignored
    on entry: the fake testssl's hung child in test_tls_parallel never took its TERM ("mass-mode: unknown"). The guard's
    stop-handler test left its handler on TERM and HUP, test_cli's in-process `run` tests (cmd_run) on INT, TERM and HUP.
    tests/test_next294_signal_hygiene.py pins them."""
    import signal
    sigs = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    before = [signal.getsignal(s) for s in sigs]
    yield
    for sig, handler in zip(sigs, before):
        if handler is not None:                    # None: set outside Python; left as it is
            signal.signal(sig, handler)


REAL_ENGINE_REFUSED = "tests never launch the real engine (P3-C2-25N)"
_FAKES_ONLY = pytest.MonkeyPatch()


def _argv_text(items) -> list[str]:
    import os
    return [os.fsdecode(a) if isinstance(a, (str, bytes, os.PathLike)) else str(a) for a in items]


def _fakes_only_install(patch: pytest.MonkeyPatch) -> None:
    """No test starts the real scan engine (P3-C2-25N). Every child process goes through one of:
    Popen._execute_child (subprocess.run, check_output, os.popen and asyncio's subprocesses too), or
    the os module's own starters (system, posix_spawn[p], spawn*, exec*). A call whose argv names
    the engine (app.quickstart_launch.is_engine_argv: `-m scanengine.cli`, `scanengine/cli.py`,
    the `scan run|quickstart` console script, any of these inside shell text) is refused before a
    child exists. Popen also checks `[executable, *argv[1:]]`, what really runs. The one pass is a
    Popen argv whose argv[1] is one of the repo's fakes (tests/fake_quickstart.py,
    tests/fake_engine.py), with no shell and no `executable`: `fake …; real …` is one shell string.
    Popen itself stays the class, so isinstance and subclasses keep working. Installed at configure
    time, before collection, so module-level code and every fixture scope run guarded."""
    import inspect
    import os
    import subprocess
    from app.quickstart_launch import is_engine_argv, is_test_fake_argv

    original = subprocess.Popen._execute_child
    signature = inspect.signature(original)

    def _fakes_only_execute_child(self, args, *rest, **kwargs):
        bound = signature.bind(self, args, *rest, **kwargs).arguments
        shell, cwd, executable = bound.get("shell", False), bound.get("cwd"), bound.get("executable")
        if isinstance(args, (str, bytes, os.PathLike)):
            argv = _argv_text([args])
        else:
            args = list(args)                        # an iterator is read once, here and below alike
            argv = _argv_text(args)
        forms = [argv] if executable is None else [argv, [*_argv_text([executable]), *argv[1:]]]
        if any(is_engine_argv(form) for form in forms):
            child_cwd = None if cwd is None else os.fsdecode(cwd)
            if shell or executable is not None or not is_test_fake_argv(argv, cwd=child_cwd):
                raise RuntimeError(REAL_ENGINE_REFUSED)
        return original(self, args, *rest, **kwargs)

    patch.setattr(subprocess.Popen, "_execute_child", _fakes_only_execute_child)

    def guard_os(name, split):
        """Wrap os.<name>; `split(args)` gives (path, argv) of the call, path None for os.system."""
        real = getattr(os, name, None)
        if real is None:
            return

        def _fakes_only_os(*args, **kwargs):
            path, argv = split(args)
            argv = _argv_text(argv)
            forms = [argv] if path is None else [argv, [*_argv_text([path]), *argv[1:]]]
            if any(is_engine_argv(form) for form in forms):
                same = path is not None and argv and _argv_text([path])[0] == argv[0]
                if not (same and is_test_fake_argv(argv)):
                    raise RuntimeError(REAL_ENGINE_REFUSED)
            return real(*args, **kwargs)

        _fakes_only_os.__name__ = f"_fakes_only_{name}"
        patch.setattr(os, name, _fakes_only_os)

    guard_os("system", lambda a: (None, [a[0]]))
    for name in ("posix_spawn", "posix_spawnp", "execv", "execve", "execvp", "execvpe"):
        guard_os(name, lambda a: (a[0], a[1]))                             # (path, argv, ...)
    for name in ("spawnv", "spawnve", "spawnvp", "spawnvpe"):
        guard_os(name, lambda a: (a[1], a[2]))                             # (mode, path, argv, ...)
    for name in ("execl", "execlp"):
        guard_os(name, lambda a: (a[0], a[1:]))                            # (path, *argv)
    for name in ("execle", "execlpe"):
        guard_os(name, lambda a: (a[0], a[1:-1]))                          # (path, *argv, env)
    for name in ("spawnl", "spawnlp"):
        guard_os(name, lambda a: (a[1], a[2:]))                            # (mode, path, *argv)
    for name in ("spawnle", "spawnlpe"):
        guard_os(name, lambda a: (a[1], a[2:-1]))                          # (mode, path, *argv, env)


def pytest_configure(config):
    _fakes_only_install(_FAKES_ONLY)


def pytest_unconfigure(config):
    _FAKES_ONLY.undo()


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


# NEXT 265: a parallel run outside coord/suite.sh leaves its new-session fakes alive if it is killed (a warning only, pen
# 30 Nov). Outside the fakes-only guard above, whose bytes tests/test_next265_guard_unchanged.py pins.
def pytest_sessionstart(session):
    import os
    cfg = session.config
    if getattr(cfg.option, "numprocesses", None) and not hasattr(cfg, "workerinput") and not os.environ.get("SCAN_SUITE_SH"):
        tr = cfg.pluginmanager.get_plugin("terminalreporter")
        if tr is not None:
            tr.write_line("WARNING: a parallel run outside coord/suite.sh: if it is killed, its fakes outlive it "
                          "(NEXT 265); stop suites with suite-stop.sh", yellow=True, bold=True)


@pytest.fixture(autouse=True)
def _no_fake_engine_outlives_its_test():
    """NEXT 384(a): a fake engine this worker still holds when a test ends is stopped and killed here
    (tests/fake_reaper.py), after every launcher fixture's own closer has run. A test that failed, errored,
    skipped or was interrupted still tears its fixtures down; without this, a fake left behind runs until the
    worker exits, out of the worker's own process group and - until its parent then changes - outside the fakes'
    orphan watch, in the host netns (the false "a real scan runs" of NEXT 488)."""
    yield
    fake_reaper.reap_own_fakes()


def pytest_sessionfinish(session, exitstatus):
    """NEXT 384(a): a last sweep for a fake started outside a test's own window (a module fixture's teardown)."""
    fake_reaper.reap_own_fakes()


# L-2DEC-XDIST-ID (Swayam 2 Dec): a test id holding a memory address fails the run, focused or full (tests/stable_ids.py).
from stable_ids import pytest_collection_modifyitems  # noqa: E402,F401
