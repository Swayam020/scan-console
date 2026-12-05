"""NEXT 523 (R4, pipeline.py): the narrowed broad excepts keep their old fail-closed paths.

Each test injects a realistic exception the old `except Exception` caught and asserts the same
outcome the broad handler produced; the base sha (e256ec25) passes these too, and a mutation that
removes the handler (except ()) fails them. No behaviour change: the run files are malformed, the
estimate falls back, the recorded count stands, the cleared devices go back to fragile.

Fakes only; documentation addresses."""
import json

import pytest

from helpers import FakeGuard, make_ctx, make_scope
from scanengine import pipeline
from scanengine.run import RunState, StageState

A, B = "192.0.2.1", "192.0.2.2"


def _ctx(tmp_path, **kw):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    return make_ctx(run, guard=FakeGuard(run, vet=False), scope=make_scope(["192.0.2.0/24"]), **kw)


def _state(stages):
    return RunState(id="r", range="192.0.2.0/24", profile="standard",
                    started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                    stages=stages)


def _partial_ports(with_open=4):
    return _state({"discover": StageState("done", counts={"live": with_open}),
                   "ports": StageState("partial", counts={"hosts": with_open, "with_open": with_open})})


# --- L187: _counts_in's R29 share path: an unreadable ports.json keeps the recorded count ----------

@pytest.mark.parametrize("body", [
    "not json",                                            # ValueError (JSON decode)
    "[1, 2]",                                             # AttributeError: a list has no .items()
    '{"192.0.2.1": 7}',                                    # TypeError: an int is not iterable
    '{"192.0.2.1": [7]}',                                  # AttributeError: an int has no .get
])
def test_a_malformed_ports_json_keeps_the_recorded_share(tmp_path, body):
    ctx = _ctx(tmp_path)
    (ctx.run_dir / "ports.json").write_text(body)
    state = _partial_ports()
    assert pipeline._counts_in("tls", state, ctx) == {"with_open": 4, "basis": "share"}


def test_an_unreadable_ports_json_keeps_the_recorded_share(tmp_path):
    ctx = _ctx(tmp_path)
    (ctx.run_dir / "ports.json").mkdir()                    # read_text: IsADirectoryError (OSError)
    state = _partial_ports()
    assert pipeline._counts_in("tls", state, ctx) == {"with_open": 4, "basis": "share"}


def test_a_readable_ports_json_still_counts_only_confirmed_hosts(tmp_path):
    """The control: the narrowed handler is on the normal path too."""
    ctx = _ctx(tmp_path)
    (ctx.run_dir / "ports.json").write_text(json.dumps({
        A: [{"port": 443}], B: [{"port": 443, "unconfirmed": True}]}))
    state = _partial_ports()
    assert pipeline._counts_in("tls", state, ctx) == {"with_open": 1, "basis": "share"}


# --- L215: _confirmed_or_none ----------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "not json",
    "[1, 2]",
    '{"192.0.2.1": 7}',
    '{"192.0.2.1": [7]}',
])
def test_confirmed_or_none_reads_a_malformed_ports_json_as_none(tmp_path, body):
    ctx = _ctx(tmp_path)
    (ctx.run_dir / "ports.json").write_text(body)
    assert pipeline._confirmed_or_none(ctx) is None


def test_confirmed_or_none_reads_an_unreadable_ports_json_as_none(tmp_path):
    ctx = _ctx(tmp_path)
    (ctx.run_dir / "ports.json").mkdir()
    assert pipeline._confirmed_or_none(ctx) is None


def test_confirmed_or_none_still_drops_unconfirmed_ports(tmp_path):
    ctx = _ctx(tmp_path)
    (ctx.run_dir / "ports.json").write_text(json.dumps({
        A: [{"port": 80}, {"port": 443, "unconfirmed": True}]}))
    assert pipeline._confirmed_or_none(ctx) == {A: [{"port": 80}]}


def test_confirmed_or_none_missing_file_is_none(tmp_path):
    assert pipeline._confirmed_or_none(_ctx(tmp_path)) is None


# --- L142: the discover estimate: a context that cannot list its sweep has no estimate -------------

def test_a_range_outside_scope_gives_no_discover_estimate(tmp_path):
    ctx = _ctx(tmp_path, target_range="198.51.100.0/30")     # scope.hosts: ValueError
    assert pipeline._counts_in("discover", _state({"discover": StageState()}), ctx) == {}


def test_a_malformed_link_gives_no_discover_estimate(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.links = ("not-a-network",)                          # link_edges: AttributeError
    assert pipeline._counts_in("discover", _state({"discover": StageState()}), ctx) == {}


def test_a_normal_sweep_still_counts_its_targets(tmp_path):
    ctx = _ctx(tmp_path)
    assert pipeline._counts_in("discover", _state({"discover": StageState()}), ctx) == {
        "targets": 5}                                       # 192.0.2.0/29 has 6 hosts, less this machine (.6)


# --- L831: _backstop's versions.json read: an unreadable file widens every cleared device -----------

def _cleared(tmp_path, versions_marker=None, make_dir=False):
    ctx = _ctx(tmp_path)
    path = ctx.run_dir / "versions.json"
    if make_dir:
        path.mkdir()
    elif versions_marker is not None:
        path.write_text(versions_marker)
    state = _state({"versions": StageState("done")})
    state.auto_fragile = {}
    state.hypervisor = {ip: {"verdict": "cleared", "kinds": ["vmware"], "why": "negative",
                             "device": [A, B]} for ip in (A, B)}
    return state, ctx


def _assert_widened_back(state, ctx):
    blocked = pipeline._backstop(state, ctx, state.stages["versions"])
    assert blocked is None                                   # not a backstop failure: the normal widen path
    assert state.stages["versions"].counts["hv_backstop"] == 2
    assert set(state.auto_fragile) == {A, B}
    assert {e["signature"] for e in state.auto_fragile.values()} == {pipeline.HV_BACKSTOP}
    assert {r["verdict"] for r in state.hypervisor.values()} == {"kept"}
    assert {r["why"] for r in state.hypervisor.values()} == {"backstop-unbacked"}


def test_a_malformed_versions_json_widens_every_cleared_device(tmp_path):
    state, ctx = _cleared(tmp_path, "not json")             # ValueError
    _assert_widened_back(state, ctx)


def test_an_unreadable_versions_json_widens_every_cleared_device(tmp_path):
    state, ctx = _cleared(tmp_path, make_dir=True)           # IsADirectoryError (OSError)
    _assert_widened_back(state, ctx)


def test_a_non_mapping_versions_json_widens_every_cleared_device(tmp_path):
    state, ctx = _cleared(tmp_path, "[1, 2]")                # json loads, not a dict: the table is {}
    _assert_widened_back(state, ctx)


def test_a_backed_clear_still_stays_clear(tmp_path):
    """The control: a readable record with the read port keeps the device cleared."""
    versions = {ip: {"ports": [{"port": 443, "proto": "tcp", "service": "https",
                                "product": "nginx", "scripts": {}}]} for ip in (A, B)}
    state, ctx = _cleared(tmp_path, json.dumps(versions))
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert state.stages["versions"].counts["hv_backstop"] == 0
    assert state.auto_fragile == {}
    assert {r["verdict"] for r in state.hypervisor.values()} == {"cleared"}


# --- L636: _tier_save: the record is best effort; a save failure never stops the run -------------

class _SaveFails:
    """The one method _tier_save calls. Raises what RunState.save really raises for a record it
    cannot write (measured: a lock/set/bytes -> TypeError, >4300-digit int -> ValueError, a
    circular/deep record -> RecursionError, a full or read-only disk -> OSError)."""

    def __init__(self, error):
        self.error = error
        self.calls = []
        self.fragile_tiers = None

    def save(self, run_dir):
        self.calls.append(run_dir)
        raise self.error


@pytest.mark.parametrize("error", [
    OSError("No space left on device"),
    TypeError("Object of type set is not JSON serializable"),
    ValueError("Exceeds the limit (4300 digits) for integer string conversion"),
    RecursionError("maximum recursion depth exceeded"),
])
def test_tier_save_swallows_a_save_failure(tmp_path, error):
    ctx = _ctx(tmp_path)
    state = _SaveFails(error)
    pipeline._tier_save(state, ctx)                  # the old broad handler's outcome: no raise
    assert state.calls == [ctx.run_dir]              # the save was tried, then the failure dropped


def test_tier_none_survives_a_save_failure_and_keeps_the_error_record(tmp_path):
    """The crash path: _tier_none is called from run_pipeline with no handler above it."""
    ctx = _ctx(tmp_path)
    state = _SaveFails(OSError("read-only filesystem"))
    pipeline._tier_none(state, ctx, "no tier plan: the hand-off failed")
    assert state.fragile_tiers == {"error": "no tier plan: the hand-off failed"}
    assert state.calls == [ctx.run_dir]


def test_tier_save_still_writes_a_good_record(tmp_path):
    """The control: the normal save is the path the handler protects."""
    ctx = _ctx(tmp_path)
    state = _state({"discover": StageState()})
    state.fragile_tiers = {"devices": []}
    pipeline._tier_save(state, ctx)
    assert json.loads((ctx.run_dir / "run.json").read_text())["fragile_tiers"] == {"devices": []}