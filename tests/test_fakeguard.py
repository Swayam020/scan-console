"""The test fake guard vets by default (architect review TEST1, 20 Nov).

A FakeGuard used to record any argv a stage built and hand back canned output; a test proved the
guard would have let the call run only when it remembered to call `vet_calls(guard)` afterwards,
and most did not. Now every recorded call is put through the real allow-only grammar as it is
recorded, against the scope, names and run folder the test's StageContext was built with, and the
suite-wide hook in conftest.py fails any test whose fake guard saw a call the real guard would
have refused. A test that records an invalid argv on purpose says so with `vet=False` (or, like
the refusal tests here, drains `fake_guard_refusals()` itself after asserting on them).
"""
from helpers import FakeGuard, fake_guard_refusals, make_ctx, make_scope

GOOD = lambda run: ["-sT", "-n", "-p", "80", "-oX", str(run / "ports.xml"), "192.0.2.2"]  # noqa: E731


def test_a_call_the_grammar_takes_records_no_refusal(tmp_path):
    guard = FakeGuard(tmp_path)
    make_ctx(tmp_path, guard)
    assert guard.call("nmap", GOOD(tmp_path), "nmap.log") == 0
    assert guard.calls == [("nmap", GOOD(tmp_path))]
    assert guard.grammar_refusals == []


def test_an_out_of_scope_target_is_a_recorded_refusal_naming_the_call(tmp_path):
    guard = FakeGuard(tmp_path)
    make_ctx(tmp_path, guard)
    argv = [*GOOD(tmp_path)[:-1], "198.51.100.7"]          # outside the test scope
    guard.call("nmap", argv, "nmap.log")
    assert guard.calls == [("nmap", argv)]                 # still recorded, still played
    [msg] = guard.grammar_refusals
    assert "nmap" in msg and "198.51.100.7" in msg and "not an in-scope literal IPv4" in msg
    assert fake_guard_refusals() == [msg]    # what the conftest hook would fail on; drained here


def test_a_tool_the_grammar_does_not_know_is_a_refusal(tmp_path):
    guard = FakeGuard(tmp_path)
    guard.call("masscan", ["192.0.2.2"], "masscan.log")
    [msg] = guard.grammar_refusals
    assert "masscan" in msg and "not on the allow-list" in msg
    assert fake_guard_refusals() == [msg]


def test_the_context_scope_is_what_the_call_is_vetted_against(tmp_path):
    # a test that hands make_ctx a wider scope vets against it, as the real guard would
    guard = FakeGuard(tmp_path)
    make_ctx(tmp_path, guard, scope=make_scope(["198.51.100.0/24"]))
    guard.call("nmap", [*GOOD(tmp_path)[:-1], "198.51.100.7"], "nmap.log")
    assert guard.grammar_refusals == []


def test_the_denied_host_is_refused_by_default(tmp_path):
    guard = FakeGuard(tmp_path)          # no make_ctx: the helpers' default scope, .1 denied
    guard.call("nmap", [*GOOD(tmp_path)[:-1], "192.0.2.1"], "nmap.log")
    assert len(guard.grammar_refusals) == 1
    assert fake_guard_refusals() == guard.grammar_refusals


def test_vet_false_is_the_explicit_opt_out(tmp_path):
    guard = FakeGuard(tmp_path, vet=False)
    guard.call("nmap", ["--bogus"], "nmap.log")
    assert guard.calls == [("nmap", ["--bogus"])] and guard.grammar_refusals == []


def test_the_suite_hook_lists_every_refusal_of_every_guard(tmp_path):
    fake_guard_refusals()                # drain what this test's own setup recorded
    a, b = FakeGuard(tmp_path), FakeGuard(tmp_path)
    a.call("nmap", ["--bogus"], "a.log")
    b.call("nmap", [*GOOD(tmp_path)[:-1], "198.51.100.7"], "b.log")
    FakeGuard(tmp_path, vet=False).call("nmap", ["--bogus"], "c.log")
    msgs = fake_guard_refusals()
    assert len(msgs) == 2 and "--bogus" in msgs[0] and "198.51.100.7" in msgs[1]
    assert fake_guard_refusals() == []   # drained: the next test starts clean
