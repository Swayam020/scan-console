"""NEXT 624d1 acceptance (spec 2026-12-06-self-fixing-scans-design.md §10 "On QuietRefused" and "Where the
QuietRefused clause sits (624d)"; test 9's QuietRefused parts).

A `QuietRefused` is the race between a stage's quiet filter and the guard's quiet gate: a mark landed after the
stage read `guard.quiet_set()`. Each call site gets its own `except QuietRefused`, placed before its broad clause:
- a list call re-reads the set, drops those items and calls ONCE more (a testssl-mass re-call first renames the
  refused call's file to tls/targets-refused-<k>.txt, since the targets file is O_EXCL);
- a second QuietRefused on that re-call: quiet items "not checked" (why `quiet`), the others (why
  `quiet_refused`); the stage goes on; there is no third call;
- a one-target call: "not checked" (why `quiet`) and the stage goes on;
- a re-call shares the original call's deadline: timeout = min(normal, what is left of the original); under 60 s
  left it is not started and its items read "not checked" (why `no_time`);
- a plain `Refused` is handled exactly as on main (under web `scale` it still aborts every device).

The gate refuses before any process starts, so the fakes raise from the guard's `call` (the FakeGuard records the
argv first: a refused call still shows in `guard.calls`). The quiet set is a plain set the handler grows, exactly
when the gate would have seen the mark. The re-call's clock is `time.monotonic` (the clock web.py:632 times its
stage with, and the one `StageContext.fix_until` is read in, stages/__init__.py:175).
"""
import json
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from helpers import FakeGuard, make_ctx, tool_infos
from test_stages import SEQUENTIAL, TESTSSL_JSON, versions_json

from scanengine.grammar import Refused
from scanengine.guard import QuietRefused
from scanengine.intensity import SCALE, TODAY
from scanengine.stages import tls, web

QUIET, OTHER, THIRD = "192.0.2.2", "192.0.2.3", "192.0.2.4"
FOURTH, FIFTH = "192.0.2.5", "192.0.2.6"


def gate_refusal(ip: str) -> QuietRefused:
    return QuietRefused(f"{ip}: the device is quiet: no further checks")     # the gate's own words (guard.py)


def run_stage(stage, ctx):
    """The stage's result; a QuietRefused that leaves the stage is the missing 624d clause, said as such."""
    try:
        return stage.run(ctx)
    except QuietRefused as exc:
        pytest.fail(f"QuietRefused escaped {stage.__name__}.run: no own `except QuietRefused` at the call site "
                    f"(624d): {exc}")


def has_row(result, ip: str, why: str) -> bool:
    return any(isinstance(r, dict) and r.get("item") == ip and r.get("why") == why
               for r in (result.counts.get("not_checked") or []))


def tls_world(run_dir: Path, refuse):
    """A FakeGuard playing testssl-mass and testssl. `refuse(n, targets)` is asked before the n-th testssl-mass call
    (1-based) with the ip:port targets of the file it was handed; an exception it returns is raised (the gate's
    refusal, no process). Otherwise every line's (or the single's) --jsonfile gets a real testssl answer.
    Returns (guard, mass): `mass` is each testssl-mass call's target list, in call order."""
    mass: list[list[str]] = []

    def handler(tool, args, log):
        if tool == "testssl-mass":
            lines = Path(args[args.index("--file") + 1]).read_text().splitlines()
            targets = [line.split(" ")[-1] for line in lines]
            mass.append(targets)
            exc = refuse(len(mass), targets)
            if exc is not None:
                raise exc
            for line in lines:
                toks = line.split(" ")
                Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {toks[-1]}\n")
                Path(toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
            return 0
        assert tool == "testssl"
        out = Path(args[args.index("--jsonfile") + 1])
        (out if out.is_absolute() else run_dir / out).write_text(TESTSSL_JSON)
        return 0

    return FakeGuard(run_dir, handler=handler), mass


def with_quiet(guard, quiet: set):
    guard.quiet_set = lambda: frozenset(quiet)
    return guard


# --- 1: the testssl-mass race: rename, then ONE re-call without the quiet item --------------------------------------

def test_tls_mass_race_renames_the_refused_file_and_recalls_once_without_the_quiet_item(tmp_path):
    versions_json(tmp_path, {ip: [(443, "https", True)] for ip in (QUIET, OTHER, THIRD)})
    quiet: set[str] = set()

    def refuse(n, targets):
        if n == 1:                         # the mark lands between the stage's filter and the gate
            quiet.add(QUIET)
            return gate_refusal(QUIET)
        return None

    guard, mass = tls_world(tmp_path, refuse)
    with_quiet(guard, quiet)
    result = run_stage(tls, make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=TODAY))

    assert f"{QUIET}:443" in mass[0]
    assert len(mass) == 2, mass                                        # ONE re-call
    assert sorted(mass[1]) == [f"{OTHER}:443", f"{THIRD}:443"]         # without the quiet item
    assert [t for t, _a in guard.calls] == ["testssl-mass", "testssl-mass"]
    refused = tmp_path / "tls" / "targets-refused-1.txt"
    assert refused.is_file(), sorted(p.name for p in (tmp_path / "tls").iterdir())
    assert f"{QUIET}:443" in refused.read_text()                       # the refused call's own file, kept
    assert f"{QUIET}:443" not in (tmp_path / "tls" / "targets.txt").read_text()
    assert result.state == "done", result
    assert result.counts["checked"] == 2
    assert has_row(result, QUIET, "quiet")


# --- 2: a second QuietRefused: two whys, no third call, the stage goes on --------------------------------------------

def test_tls_second_quiet_refused_reads_not_checked_with_both_whys_and_makes_no_third_call(tmp_path):
    # scale: one round per host's k-th port. Round 1 = every host's :443 (refused twice), round 2 = the two :8443
    # targets: the stage goes on to it.
    table = {ip: [(443, "https", True)] for ip in (QUIET, OTHER, THIRD)}
    table |= {ip: [(443, "https", True), (8443, "https", True)] for ip in (FOURTH, FIFTH)}
    versions_json(tmp_path, table)
    quiet: set[str] = set()

    def refuse(n, targets):
        if n == 1:
            quiet.add(QUIET)
            return gate_refusal(QUIET)
        if n == 2:                         # a second mark lands before the re-call's gate
            quiet.add(OTHER)
            return gate_refusal(OTHER)
        return None

    guard, mass = tls_world(tmp_path, refuse)
    with_quiet(guard, quiet)
    result = run_stage(tls, make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SCALE))

    assert f"{QUIET}:443" in mass[0] and f"{THIRD}:443" in mass[0]
    assert f"{QUIET}:443" not in mass[1] and f"{THIRD}:443" in mass[1]     # the one re-call
    # no third call for round 1's items: THIRD:443 was asked twice, never again (no mass, no single)
    assert sum(f"{THIRD}:443" in m for m in mass) == 2, mass
    assert not [a for t, a in guard.calls if t == "testssl"], guard.calls
    # the stage went on: round 2 was called and checked
    assert len(mass) == 3, mass
    assert sorted(mass[2]) == [f"{FOURTH}:8443", f"{FIFTH}:8443"]
    assert result.state != "failed", result
    assert result.counts["checked"] == 2
    assert has_row(result, QUIET, "quiet")
    assert has_row(result, OTHER, "quiet")                 # quiet by the second refusal's re-read
    assert has_row(result, THIRD, "quiet_refused")         # not quiet: refused only by the race
    assert not has_row(result, QUIET, "quiet_refused") and not has_row(result, OTHER, "quiet_refused")


# --- 3: a one-target call: not checked (why quiet), the stage goes on -------------------------------------------------

def test_tls_single_quiet_refused_is_not_checked_quiet_and_the_next_target_is_called(tmp_path):
    versions_json(tmp_path, {QUIET: [(443, "https", True)], OTHER: [(443, "https", True)]})
    quiet: set[str] = set()

    def handler(tool, args, log):
        assert tool == "testssl"
        if args[-1] == f"{QUIET}:443":
            quiet.add(QUIET)
            raise gate_refusal(QUIET)
        (tmp_path / args[args.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
        return 0

    guard = with_quiet(FakeGuard(tmp_path, handler=handler), quiet)
    result = run_stage(tls, make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))

    asked = [a[-1] for t, a in guard.calls if t == "testssl"]
    assert asked.count(f"{QUIET}:443") == 1, asked         # a one-target call is never re-called
    assert f"{OTHER}:443" in asked                          # the stage went on
    assert result.state == "done", result
    assert result.counts["checked"] == 1 and result.counts["failed"] == 0
    assert has_row(result, QUIET, "quiet")


# --- 4: the re-call shares the original's deadline; under 60 s left it is not started -------------------------------

@pytest.mark.parametrize("left", [30, 120])
def test_tls_recall_shares_the_original_deadline_and_under_60_s_left_is_not_started(tmp_path, monkeypatch, left):
    versions_json(tmp_path, {ip: [(443, "https", True)] for ip in (QUIET, OTHER, THIRD)})
    quiet: set[str] = set()
    real_monotonic = time.monotonic
    skew = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: real_monotonic() + skew[0])
    guard_box: list[FakeGuard] = []

    def refuse(n, targets):
        if n == 1:                         # the refused call "took" all but `left` seconds of its timeout
            skew[0] += guard_box[0].timeouts[0] - left
            quiet.add(QUIET)
            return gate_refusal(QUIET)
        return None

    guard, mass = tls_world(tmp_path, refuse)
    guard_box.append(guard)
    with_quiet(guard, quiet)
    result = run_stage(tls, make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=TODAY))

    assert result.state != "failed", result
    assert has_row(result, QUIET, "quiet")
    if left < 60:
        assert len(mass) == 1 and len(guard.calls) == 1, guard.calls     # not started, nothing else either
        assert has_row(result, OTHER, "no_time") and has_row(result, THIRD, "no_time")
    else:
        assert len(mass) == 2, mass
        assert sorted(mass[1]) == [f"{OTHER}:443", f"{THIRD}:443"]
        assert 60 <= guard.timeouts[1] <= left, guard.timeouts           # min(normal, what is left)
        assert not has_row(result, OTHER, "no_time")


# --- 5: web under scale: QuietRefused ends ONE device's turn; a plain Refused still aborts every device --------------

def web_world(run_dir: Path, quiet: set, raise_for_quiet):
    """httpx answers every -u; nuclei refuses any call naming QUIET with `raise_for_quiet()`, writes empty output
    otherwise."""
    def handler(tool, args, log):
        if tool == "httpx":
            out = args[args.index("-o") + 1]
            rows = []
            for url in (args[i + 1] for i, a in enumerate(args) if a == "-u"):
                parts = urlsplit(url)
                rows.append({"url": url, "host": parts.hostname, "port": str(parts.port), "scheme": parts.scheme,
                             "status_code": 200, "title": "", "webserver": "nginx", "tech": [],
                             "hash": {"body_sha256": "a" * 64}, "header": {"content_type": "text/html"}})
            (run_dir / out).write_text("".join(json.dumps(r) + "\n" for r in rows))
            return 0
        assert tool == "nuclei"
        if any(QUIET in str(a) for a in args):
            raise raise_for_quiet()
        (run_dir / args[args.index("-jle") + 1]).write_text("")
        return 0

    return with_quiet(FakeGuard(run_dir, handler=handler), quiet)


def nuclei_naming(guard, ip):
    return [a for t, a in guard.calls if t == "nuclei" and any(ip in str(x) for x in a)]


def test_web_scale_quiet_refused_ends_one_devices_turn_and_the_others_go_on(tmp_path):
    versions_json(tmp_path, {ip: [(80, "http", False)] for ip in (QUIET, OTHER, THIRD)})
    quiet: set[str] = set()

    def mark_and_refuse():
        quiet.add(QUIET)
        return gate_refusal(QUIET)

    guard = web_world(tmp_path, quiet, mark_and_refuse)
    result = run_stage(web, make_ctx(tmp_path, guard, profile={"nuclei": True},
                                     tools=tool_infos("nuclei", "httpx"), intensity=SCALE))

    assert len(nuclei_naming(guard, QUIET)) == 1, guard.calls    # its turn ended at the refusal: no further call
    assert nuclei_naming(guard, OTHER) and nuclei_naming(guard, THIRD)
    assert result.state != "failed", result
    assert has_row(result, QUIET, "quiet")


def test_web_scale_plain_refused_still_aborts_every_device_as_on_main(tmp_path):
    """Pin (green on main, must stay green): only QuietRefused gets the per-device clause; a plain Refused under
    `scale` aborts every device and leaves the stage, as web.py's pool handler does today."""
    versions_json(tmp_path, {ip: [(80, "http", False)] for ip in (QUIET, OTHER, THIRD)})
    guard = web_world(tmp_path, set(), lambda: Refused(f"{QUIET}: not in scope"))
    with pytest.raises(Refused) as caught:
        web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                         tools=tool_infos("nuclei", "httpx"), intensity=SCALE))
    assert type(caught.value) is Refused                     # never turned into a QuietRefused or swallowed
