"""NEXT 294 (1 Dec, root cause): test_tls_parallel's end-to-end test failed in full suites ("mass-mode: unknown", not
timeout) only when an xdist worker had run tests/test_render_kit_root_cleanup.py before it. That file calls render_kit.main()
in-process, and main()'s `finally` sets SIGTERM and SIGINT to SIG_IGN (right for the kit's own process: a second stop never
cuts close() short), which nothing undid. Every child a later test started in that worker inherited TERM ignored, and bash
cannot trap a signal ignored on entry: the fake testssl's hung child never took its TERM, slept its 30 s out and wrote no
JSON. Load had nothing to do with it (64 parallel copies alone: 64 passed). tests/test_guard.py's stop-handler test also left
its Python handlers on TERM and HUP, and tests/test_cli.py's in-process `run` tests (cmd_run's install_stop_handler) on INT,
TERM and HUP (review 793d4290). conftest now puts TERM, INT and HUP back after every test."""
import signal
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def test_a_child_can_trap_term():
    """The probe: a bash child of this worker traps TERM (exit 7); with TERM ignored it lives on and exits 0."""
    rc = subprocess.run(["bash", "-c", 'trap "exit 7" TERM; kill -TERM $$; exit 0'], timeout=30).returncode
    assert rc == 7


def test_a_child_can_trap_int():
    """The same for INT (review 793d4290 SHOULD): render_kit leaves INT ignored too, and a child cannot trap it then."""
    rc = subprocess.run(["bash", "-c", 'trap "exit 8" INT; kill -INT $$; exit 0'], timeout=30).returncode
    assert rc == 8


def test_no_stop_handler_left_on_term_or_hup():
    """The other probe: no test's stop handler (scanengine.cli.install_stop_handler's stop_now) is still on INT, TERM or HUP."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        assert getattr(signal.getsignal(sig), "__name__", "") != "stop_now", sig


def test_tests_that_change_handlers_leave_none_behind():
    """RED before the conftest fixture: the tests that change handlers first, then both probes, in one process, as an
    xdist worker can run them (-n 4 deals tests out one by one, so any order is possible in a full suite)."""
    here = TESTS / Path(__file__).name
    out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:randomly",
                          f"{TESTS / 'test_guard.py'}::test_sigint_in_the_main_thread_stops_the_tool_without_deadlock",
                          f"{TESTS / 'test_cli.py'}::test_run_allows_a_subset_of_its_profiles_stages",   # stop_now on INT/TERM/HUP
                          str(TESTS / "test_render_kit_root_cleanup.py"),   # after the guard test: its SIG_IGN stays on TERM
                          f"{here}::test_a_child_can_trap_term", f"{here}::test_a_child_can_trap_int",
                          f"{here}::test_no_stop_handler_left_on_term_or_hup"],
                         cwd=TESTS.parent, capture_output=True, text=True, timeout=240)
    assert out.returncode == 0, out.stdout[-3000:]
