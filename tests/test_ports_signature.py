"""ports: the auto-fragile signature ports join the extra call for every profile (Z0 Z3, RZ-4), and
a failed signature-port call fails closed. One retry on a non-zero exit only; a timeout, a second
failure or a broken ruleset turns every live host with none of 22, 445 or 3389 confirmed into an
auto-fragile candidate ("signature ports not listed", recorded in the ports counts for the hand-off)
and the stage ends partial. Synthetic RFC 5737 addresses only."""
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
from scanengine import autofragile, common_ports, rules
from scanengine.engagement import load_profiles
from scanengine.guard import QuietRefused
from scanengine.intensity import SCALE, TODAY
from scanengine.stages import ports

CONFIG = Path(__file__).resolve().parents[1] / "config"
A, B, C, D = "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"
LIVE = [{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in (A, B, C, D)]
SIG = autofragile.signature_ports(rules.load_layers(CONFIG / "rules.yml", None))
COMMON = common_ports.ports()      # FIX 1: standard lists them between its own and the signature ports
PROFILES = load_profiles(CONFIG / "profiles.yml")
FALLBACK = "signature ports not listed"
# A has 22 confirmed, B 445, C 3389 (all three keep their deep probes); D has only 80
TOP_FOUND = [(A, 22), (B, 445), (C, 3389), (D, 80)]


def common(name):
    return COMMON if PROFILES[name].get("common_ports") is True else []


def test_the_signature_list_is_the_designs_35():
    assert len(SIG) == 35 == len(set(SIG))      # NEXT 343 T2: 27 + 8 (MELSEC unlisted)


def setup(tmp_path, rules_text=None):
    """hosts.json, and the product rules.yml where make_ctx puts config_dir (the run folder)."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    if rules_text is None:
        shutil.copy(CONFIG / "rules.yml", tmp_path / "rules.yml")
    else:
        (tmp_path / "rules.yml").write_text(rules_text)


def naabu_file(found):
    return "".join(json.dumps({"ip": ip, "port": p, "protocol": "tcp"}) + "\n" for ip, p in found)


def xml_for(found):
    by: dict[str, list[int]] = {}
    for ip, p in found:
        by.setdefault(ip, []).append(p)
    return nmap_xml(*(xhost(ip, ports="".join(xport(p, "svc") for p in ps)) for ip, ps in by.items()))


def naabu_guard(tmp_path, extra_plays=(0,), extra_found=(), confirm_found=None):
    """naabu top-N writes TOP_FOUND; each extra (-p) call plays the next of `extra_plays` (an exit
    code, or "timeout"), writing `extra_found` when it exits 0; nmap confirms what it is asked."""
    plays = list(extra_plays)

    def handler(tool, args, log):
        if tool == "naabu":
            out = args[args.index("-o") + 1]
            if out == "naabu.json":
                (tmp_path / out).write_text(naabu_file(TOP_FOUND))
                return 0
            play = plays.pop(0)
            if play == "timeout":
                raise subprocess.TimeoutExpired("naabu", 1)
            if play == 0:
                (tmp_path / out).write_text(naabu_file(extra_found))
            return play
        hosts = [a for a in args if a.startswith("192.0.2.")]
        wanted = {int(p) for p in args[args.index("-p") + 1].split(",")}
        found = confirm_found if confirm_found is not None else [*TOP_FOUND, *extra_found]
        (tmp_path / args[args.index("-oX") + 1]).write_text(
            xml_for([(ip, p) for ip, p in found if ip in hosts and p in wanted]))
        return 0
    return FakeGuard(tmp_path, handler=handler)


def nmap_guard(tmp_path, extra_plays=(0,), extra_found=()):
    """No naabu: the top-ports nmap call answers TOP_FOUND; each extra call plays the next play."""
    plays = list(extra_plays)

    def handler(tool, args, log):
        if log == "ports.log":
            (tmp_path / "ports.xml").write_text(xml_for(TOP_FOUND))
            return 0
        play = plays.pop(0)
        (tmp_path / "ports-extra.xml").write_text(xml_for(extra_found) if play == 0
                                                 else "<nmaprun><host")    # half-written
        if play == "timeout":
            raise subprocess.TimeoutExpired("nmap", 1)
        return play
    return FakeGuard(tmp_path, handler=handler)


def run(tmp_path, guard, profile, naabu=True, **kw):
    tools = tool_infos("nmap", "naabu") if naabu else tool_infos("nmap")
    return ports.run(make_ctx(tmp_path, guard, profile=profile, tools=tools, **kw))


def extra_calls(guard):
    return [args for tool, args in guard.calls if "naabu-extra.json" in args or "ports-extra.xml" in args]


def listed(args):
    return [int(p) for p in args[args.index("-p") + 1].split(",")]


# --- the list: the 27 for every profile but full-with-naabu ----------------------------------------

@pytest.mark.parametrize("name", ["quick", "standard"])
def test_naabu_extra_call_holds_the_27(tmp_path, name):
    setup(tmp_path)
    guard = naabu_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES[name])
    call, = extra_calls(guard)
    assert listed(call) == [*PROFILES[name].get("extra_ports", []), *common(name), *SIG]
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


@pytest.mark.parametrize("name", ["quick", "standard", "full"])
def test_nmap_extra_call_holds_the_27_full_included(tmp_path, name):
    setup(tmp_path)
    guard = nmap_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES[name], naabu=False)
    call, = extra_calls(guard)
    assert set(SIG) <= set(listed(call))
    assert listed(call) == [*PROFILES[name].get("extra_ports", []), *common(name), *SIG]
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts
    if name == "full":
        assert result.counts["capped"] == ports.CAPPED


def test_full_with_naabu_adds_no_extra_call(tmp_path):
    setup(tmp_path)
    guard = naabu_guard(tmp_path, extra_plays=())
    result = run(tmp_path, guard, PROFILES["full"])
    assert extra_calls(guard) == []
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


def test_a_signature_port_found_only_by_the_extra_call_is_confirmed_and_kept(tmp_path):
    setup(tmp_path)
    guard = naabu_guard(tmp_path, extra_found=[(D, 9100)])
    run(tmp_path, guard, PROFILES["quick"])
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert [p["port"] for p in saved[D]] == [80, 9100]


# --- the failure rule: one retry on a non-zero exit, a timeout goes straight to the fallback -----

def assert_fallback(result, hosts=(D,)):
    assert result.state == "partial"
    assert FALLBACK in result.reason
    assert result.counts["auto_fragile_fallback"] == [{"ip": ip, "reason": FALLBACK} for ip in hosts]


@pytest.mark.parametrize("naabu", [True, False])
def test_extra_call_exits_1_twice_is_the_fallback(tmp_path, naabu):
    setup(tmp_path)
    guard = (naabu_guard if naabu else nmap_guard)(tmp_path, extra_plays=(1, 1))
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 2                     # the call and its one retry
    assert_fallback(result)                                 # A, B, C keep 22 / 445 / 3389
    assert result.counts["extra_ports"].startswith("failed:") and "exited 1" in result.counts["extra_ports"]
    n = result.counts["auto_fragile_fallback_count"]
    assert f"{n} address(es) with none of " in result.reason       # addresses, not live hosts


@pytest.mark.parametrize("naabu", [True, False])
def test_extra_call_exits_1_then_0_is_no_fallback(tmp_path, naabu):
    setup(tmp_path)
    guard = (naabu_guard if naabu else nmap_guard)(tmp_path, extra_plays=(1, 0),
                                                   extra_found=[(D, 9100)])
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 2
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts
    assert result.counts["extra_ports"] == 1
    assert "exited 1" in result.counts["extra_retry"]
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert [p["port"] for p in saved[D]] == [80, 9100]


@pytest.mark.parametrize("naabu", [True, False])
def test_extra_call_timeout_is_no_retry_and_the_fallback(tmp_path, naabu):
    setup(tmp_path)
    guard = (naabu_guard if naabu else nmap_guard)(tmp_path, extra_plays=("timeout",))
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu)
    assert len(extra_calls(guard)) == 1                     # a stall is never doubled
    assert_fallback(result)
    assert "timed out" in result.counts["extra_ports"]


@pytest.mark.parametrize("naabu", [True, False])
def test_a_retry_that_times_out_is_the_fallback_and_no_third_call(tmp_path, naabu):
    setup(tmp_path)
    guard = (naabu_guard if naabu else nmap_guard)(tmp_path, extra_plays=(2, "timeout"))
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 2
    assert_fallback(result)


def test_a_failed_nmap_extra_xml_is_never_merged(tmp_path):
    setup(tmp_path)
    guard = nmap_guard(tmp_path, extra_plays=(1, 1))
    run(tmp_path, guard, PROFILES["quick"], naabu=False)
    assert not (tmp_path / "ports-extra.xml").exists()
    assert (tmp_path / "ports-extra.failed.xml").exists()


def test_a_host_missing_from_ports_json_is_in_the_fallback(tmp_path):
    """nmap may leave a live host out of its XML: no 22/445/3389 confirmed, so fragile."""
    setup(tmp_path)
    guard = nmap_guard(tmp_path, extra_plays=(1, 1))
    (tmp_path / "hosts.json").write_text(json.dumps([*LIVE, {"ip": "192.0.2.7", "mac": "",
                                                              "seen_by": "arp"}]))
    result = run(tmp_path, guard, PROFILES["quick"], naabu=False)
    assert_fallback(result, hosts=(D, "192.0.2.7"))


def test_an_unconfirmed_22_does_not_spare_a_host(tmp_path):
    """A failed confirmation group's ports are naabu's alone (PORTS-FAIL-1): not confirmed."""
    setup(tmp_path)
    plays = [1, 1]

    def handler(tool, args, log):
        if tool == "naabu":
            out = args[args.index("-o") + 1]
            if out == "naabu.json":
                (tmp_path / out).write_text(naabu_file(TOP_FOUND))
                return 0
            return plays.pop(0)
        hosts = [a for a in args if a.startswith("192.0.2.")]
        if A in hosts:                                   # A's group (22) fails to confirm
            return 2
        wanted = {int(p) for p in args[args.index("-p") + 1].split(",")}
        (tmp_path / args[args.index("-oX") + 1]).write_text(
            xml_for([(ip, p) for ip, p in TOP_FOUND if ip in hosts and p in wanted]))
        return 0
    result = run(tmp_path, FakeGuard(tmp_path, handler=handler), PROFILES["quick"], intensity=SCALE)
    assert result.state == "partial"
    assert result.counts["failed_groups"]                # the group failure is still said
    assert "nmap confirmation failed" in result.reason and FALLBACK in result.reason
    assert result.counts["auto_fragile_fallback"] == [{"ip": A, "reason": FALLBACK},
                                                      {"ip": D, "reason": FALLBACK}]


# --- a broken ruleset is the signature-port call failing (fail closed) ----------------------------

BROKEN = "fragile:\n  - id: printer-ports\n    when: {}\n"


@pytest.mark.parametrize("rules_text", [BROKEN, None])
@pytest.mark.parametrize("name", ["quick", "standard", "full"])
@pytest.mark.parametrize("naabu", [True, False])
def test_a_broken_ruleset_is_the_fallback(tmp_path, rules_text, name, naabu):
    setup(tmp_path, rules_text=rules_text or "")
    if rules_text is None:
        (tmp_path / "rules.yml").unlink()                    # no rules file at all
    guard = (naabu_guard if naabu else nmap_guard)(tmp_path, extra_plays=(0, 0))
    result = run(tmp_path, guard, PROFILES[name], naabu=naabu)
    assert_fallback(result)
    assert result.counts["signature_ports"].startswith("failed: ")
    # the profile's own ports are still listed, once; no signature port is claimed
    calls = extra_calls(guard)
    assert len(calls) <= 1
    for call in calls:
        assert listed(call) == PROFILES[name].get("extra_ports", [])


def test_a_broken_site_layer_is_the_fallback(tmp_path):
    setup(tmp_path)
    site = tmp_path / "site-rules.yml"
    site.write_text("fragile:\n  - id: printer-ports\n    when: {ports_any: [9100]}\n")   # a built-in id
    guard = naabu_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["quick"], site_rules=site)
    assert_fallback(result)


def test_no_live_host_needs_no_ruleset(tmp_path):
    (tmp_path / "hosts.json").write_text("[]")
    result = run(tmp_path, FakeGuard(tmp_path), PROFILES["quick"])
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


# --- fix round 1 ---------------------------------------------------------------------------------

class FakeClock:
    """ports._clock in place of time.monotonic: each failing extra call advances it by `took`."""
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def timed_guard(tmp_path, clock, plays, naabu=True):
    """Each extra call plays (exit code or "timeout", seconds it took); the top-N calls take 0 s."""
    plays = list(plays)

    def handler(tool, args, log):
        is_extra = "naabu-extra.json" in args or "ports-extra.xml" in args
        if not is_extra:
            if tool == "naabu":
                (tmp_path / "naabu.json").write_text(naabu_file(TOP_FOUND))
            else:
                hosts = [a for a in args if a.startswith("192.0.2.")]
                wanted = (None if "--top-ports" in args
                          else {int(p) for p in args[args.index("-p") + 1].split(",")})
                out = args[args.index("-oX") + 1]
                (tmp_path / out).write_text(xml_for([(ip, p) for ip, p in TOP_FOUND
                                                     if ip in hosts and (wanted is None or p in wanted)]))
            return 0
        play, took = plays.pop(0)
        clock.now += took
        if play == "timeout":
            raise subprocess.TimeoutExpired(tool, 1)
        if play == 0 and "-oX" in args:      # SFH-9D ST7: a real nmap writes its -oX file even when it finds nothing
            (tmp_path / args[args.index("-oX") + 1]).write_text(xml_for([]))
        return play
    return FakeGuard(tmp_path, handler=handler)


@pytest.mark.parametrize("naabu", [True, False])
def test_a_slow_failure_leaves_no_time_to_retry(tmp_path, monkeypatch, naabu):
    """Item 1: an exit 1 at 29.5 min of naabu's 30 (or 44.5 of nmap's 45) is not retried at all:
    the extra call never takes more than one ceiling."""
    setup(tmp_path)
    clock = FakeClock()
    monkeypatch.setattr(ports, "_clock", clock)
    ceiling = ports.NAABU_TIMEOUT if naabu else ports.NMAP_TIMEOUT
    guard = timed_guard(tmp_path, clock, [(1, ceiling - 30)], naabu)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 1
    assert_fallback(result)
    assert "no retry" in result.counts["extra_ports"]


@pytest.mark.parametrize("naabu", [True, False])
def test_a_retry_gets_only_what_is_left_of_the_ceiling(tmp_path, monkeypatch, naabu):
    setup(tmp_path)
    clock = FakeClock()
    monkeypatch.setattr(ports, "_clock", clock)
    ceiling = ports.NAABU_TIMEOUT if naabu else ports.NMAP_TIMEOUT
    guard = timed_guard(tmp_path, clock, [(1, 600), (0, 5)], naabu)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 2
    extra_timeouts = [t for (tool, args), t in zip(guard.calls, guard.timeouts)
                      if "naabu-extra.json" in args or "ports-extra.xml" in args]
    assert extra_timeouts == [ceiling, ceiling - 600]
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


@pytest.mark.parametrize("naabu", [True, False])
def test_a_fast_failure_is_retried(tmp_path, monkeypatch, naabu):
    setup(tmp_path)
    clock = FakeClock()
    monkeypatch.setattr(ports, "_clock", clock)
    guard = timed_guard(tmp_path, clock, [(1, 2), (1, 2)], naabu)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 2
    assert_fallback(result)


@pytest.mark.parametrize("naabu", [True, False])
def test_a_remainder_just_under_a_minute_is_no_retry(tmp_path, monkeypatch, naabu):
    setup(tmp_path)
    clock = FakeClock()
    monkeypatch.setattr(ports, "_clock", clock)
    ceiling = ports.NAABU_TIMEOUT if naabu else ports.NMAP_TIMEOUT
    guard = timed_guard(tmp_path, clock, [(1, ceiling - ports.RETRY_FLOOR + 1)], naabu)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 1
    assert_fallback(result)


@pytest.mark.parametrize("naabu", [True, False])
def test_a_remainder_of_exactly_a_minute_is_retried(tmp_path, monkeypatch, naabu):
    setup(tmp_path)
    clock = FakeClock()
    monkeypatch.setattr(ports, "_clock", clock)
    ceiling = ports.NAABU_TIMEOUT if naabu else ports.NMAP_TIMEOUT
    guard = timed_guard(tmp_path, clock, [(1, ceiling - ports.RETRY_FLOOR), (0, 1)], naabu)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 2
    assert result.state == "done"


def test_a_torn_line_in_the_extra_naabu_file_fails_closed(tmp_path):
    """Item 2: exit 0, but a line naabu tore: what it held is unknown, so the call failed."""
    setup(tmp_path)

    def handler(tool, args, log):
        if tool == "naabu":
            out = args[args.index("-o") + 1]
            if out == "naabu.json":
                (tmp_path / out).write_text(naabu_file(TOP_FOUND))
            else:
                (tmp_path / out).write_text(naabu_file([(D, 9100)]) + '{"ip": "192.0.2.5", "po')
            return 0
        hosts = [a for a in args if a.startswith("192.0.2.")]
        wanted = {int(p) for p in args[args.index("-p") + 1].split(",")}
        (tmp_path / args[args.index("-oX") + 1]).write_text(
            xml_for([(ip, p) for ip, p in [*TOP_FOUND, (D, 9100)] if ip in hosts and p in wanted]))
        return 0
    guard = FakeGuard(tmp_path, handler=handler)
    result = run(tmp_path, guard, PROFILES["quick"])
    assert_fallback(result)
    assert result.counts["extra_unparsed"] == 1
    assert result.counts["extra_ports"] == "failed: 1 unparsed line(s)"
    assert len(extra_calls(guard)) == 1                     # a 0 exit is not retried


def test_an_unreadable_extra_xml_fails_closed_and_keeps_the_top_result(tmp_path):
    """Item 4: nmap exits 0 but its -oX file is not XML: set aside, the call failed, fallback."""
    setup(tmp_path)

    def handler(tool, args, log):
        if log == "ports.log":
            (tmp_path / "ports.xml").write_text(xml_for(TOP_FOUND))
        else:
            (tmp_path / "ports-extra.xml").write_text("<nmaprun><host")
        return 0
    guard = FakeGuard(tmp_path, handler=handler)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=False)
    assert_fallback(result)
    assert result.counts["extra_ports"] == "failed: unreadable XML"
    assert not (tmp_path / "ports-extra.xml").exists() and (tmp_path / "ports-extra.failed.xml").exists()
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert {ip: [p["port"] for p in ps] for ip, ps in saved.items()} == {
        A: [22], B: [445], C: [3389], D: [80]}


def test_a_missing_extra_xml_after_a_zero_exit_fails_closed(tmp_path):
    """SFH-9D ST7 (ports.py _nmap_extra): nmap exits 0 but its -oX file is not there. nmap writes -oX even when it finds
    nothing, so a missing file is a failed call (as discover reads it through nmap_problem, NEXT 231), never "found 0".
    Contract: counts["extra_ports"] is a "failed: ..." string (not the count 0), the signature-port fallback applies,
    and the 0 exit is not retried; the top-ports result stands."""
    setup(tmp_path)

    def handler(tool, args, log):
        if log == "ports.log":
            (tmp_path / "ports.xml").write_text(xml_for(TOP_FOUND))
        return 0                                            # the extra call writes no -oX file
    guard = FakeGuard(tmp_path, handler=handler)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=False)
    assert len(extra_calls(guard)) == 1
    said = result.counts["extra_ports"]
    assert isinstance(said, str) and said.startswith("failed:"), result.counts
    assert_fallback(result)
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert {ip: [p["port"] for p in ps] for ip, ps in saved.items()} == {
        A: [22], B: [445], C: [3389], D: [80]}


@pytest.mark.parametrize("exc", [ports.Refused("refused"), OSError("cannot start")],
                         ids=["Refused", "OSError"])
@pytest.mark.parametrize("naabu", [True, False])
def test_a_refused_or_unstartable_extra_call_fails_the_stage(tmp_path, exc, naabu):
    """RZ-12: the guard refusing the signature-port call (or the tool not starting) fails `ports`
    as before, so no deep stage runs; the call is not retried."""
    setup(tmp_path)

    def handler(tool, args, log):
        if "naabu-extra.json" in args or "ports-extra.xml" in args:
            raise exc
        if tool == "naabu":
            (tmp_path / "naabu.json").write_text(naabu_file(TOP_FOUND))
        else:
            (tmp_path / "ports.xml").write_text(xml_for(TOP_FOUND))
        return 0
    guard = FakeGuard(tmp_path, handler=handler)
    with pytest.raises(type(exc)):
        run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    assert len(extra_calls(guard)) == 1


def test_the_fallback_says_its_size_as_a_number(tmp_path):
    """Item 5: the console prints a count, never the address list."""
    setup(tmp_path)
    result = run(tmp_path, naabu_guard(tmp_path, extra_plays=(1, 1)), PROFILES["quick"])
    assert result.counts["auto_fragile_fallback_count"] == 1


def test_the_address_list_is_a_count_nobody_prints():
    """Item 5: the address list is one of the counts no reader prints (scanengine.run COUNTS_NOT_SHOWN, which the report's
    stage table reads); its count stays. The run page's twin (views.counts_text, app.js) went with that page (NEXT 458a)."""
    from scanengine.run import COUNTS_NOT_SHOWN
    assert "auto_fragile_fallback" in COUNTS_NOT_SHOWN and "auto_fragile_fallback_count" not in COUNTS_NOT_SHOWN


# --- 624d1 (§4.3): the QuietRefused race at the ports stage's own call sites --------------------------

QUIET_WORDS = "the device is quiet: no further checks"


def refuse_once(guard, ip: str, quiet: set, tool: str, log: str | None = None, match=None):
    """The gate's race: the first `tool` call with that log (and `match(args)`) marks `ip` quiet, as a
    mark landing between the stage's filter and the vet, and is refused before any process starts."""
    base = guard.handler
    state = {"done": False}

    def handler(t, args, lg):
        if (not state["done"] and t == tool and (log is None or lg == log)
                and (match is None or match(args))):
            state["done"] = True
            quiet.add(ip)
            raise QuietRefused(f"{ip}: {QUIET_WORDS}")
        return base(t, args, lg)
    guard.handler = handler
    guard.quiet_set = lambda: frozenset(quiet)
    return state


def hosts_in(args):
    """The addresses a call names, whether bare argv (nmap) or one comma-joined -host value (naabu)."""
    return [h for a in args for h in a.split(",") if h.startswith("192.0.2.")]


def not_checked(result):
    return result.counts.get("not_checked") or []


def test_a_naabu_top_ports_race_drops_the_quiet_host_and_recalls_once(tmp_path):
    setup(tmp_path)
    guard = naabu_guard(tmp_path, extra_plays=())
    quiet: set = set()
    refuse_once(guard, A, quiet, "naabu", log="naabu.log")
    result = run(tmp_path, guard, PROFILES["full"])
    top = [args for tool, args in guard.calls
           if tool == "naabu" and args[args.index("-o") + 1] == "naabu.json"]
    assert len(top) == 2, top                                      # ONE re-call
    assert A in top[0][top[0].index("-host") + 1].split(",")
    assert A not in top[1][top[1].index("-host") + 1].split(",")
    assert result.state == "done", result
    assert {"item": A, "why": "quiet"} in not_checked(result)


def test_a_top_ports_race_that_quiets_every_host_makes_no_second_call(tmp_path):
    """624d1 n4: when the re-read leaves nothing to call, the stage makes no second call; every
    refused host is recorded not checked (why quiet) and the stage goes on."""
    setup(tmp_path)
    guard = naabu_guard(tmp_path, extra_plays=())
    quiet: set = set()
    base = guard.handler

    def handler(tool, args, log):
        if tool == "naabu" and log == "naabu.log":
            quiet.update(hosts_in(args))
            raise QuietRefused(f"{A}: {QUIET_WORDS}")
        return base(tool, args, log)

    guard.handler = handler
    guard.quiet_set = lambda: frozenset(quiet)
    result = run(tmp_path, guard, PROFILES["full"])

    assert len(guard.calls) == 1, guard.calls                  # no re-call, no confirm, no extra
    assert {r["item"] for r in not_checked(result)} == {A, B, C, D}
    assert all(r["why"] == "quiet" for r in not_checked(result))
    assert result.state == "done", result
    # Review NIT-9: no address is written as an empty list ("listed, nothing open"); they are left
    # out, exactly as main's quiet filter leaves its hosts out.
    assert json.loads((tmp_path / "ports.json").read_text()) == {}


def test_a_top_ports_re_call_that_times_out_fails_the_stage_and_never_escapes(tmp_path):
    """624d1: the one re-call runs under the same timeout handling as the first call — its timeout
    is the stage's "failed: timed out", not a TimeoutExpired escaping ports.run."""
    setup(tmp_path)
    guard = naabu_guard(tmp_path, extra_plays=())
    quiet: set = set()
    base = guard.handler
    seen: list = []

    def handler(tool, args, log):
        if tool == "naabu" and log == "naabu.log":
            seen.append(args)
            if len(seen) == 1:
                quiet.add(B)
                raise QuietRefused(f"{B}: {QUIET_WORDS}")
            raise subprocess.TimeoutExpired("naabu", 1)
        return base(tool, args, log)

    guard.handler = handler
    guard.quiet_set = lambda: frozenset(quiet)
    result = run(tmp_path, guard, PROFILES["full"])

    assert len(seen) == 2, seen                            # the one re-call
    assert result.state == "failed" and "timed out after" in result.reason, result


def test_a_nmap_only_top_ports_race_drops_the_quiet_host_and_recalls_once(tmp_path):
    setup(tmp_path)
    guard = nmap_guard(tmp_path, extra_plays=(0,), extra_found=())
    quiet: set = set()
    refuse_once(guard, A, quiet, "nmap", log="ports.log")
    result = run(tmp_path, guard, PROFILES["full"], naabu=False)
    top = [args for tool, args in guard.calls
           if tool == "nmap" and args[args.index("-oX") + 1] == "ports.xml"]
    assert len(top) == 2, top                                      # ONE re-call
    assert A in hosts_in(top[0]) and A not in hosts_in(top[1])
    assert result.state == "done", result
    assert {"item": A, "why": "quiet"} in not_checked(result)


def test_a_confirm_race_drops_the_quiet_host_and_keeps_its_naabu_ports_unconfirmed(tmp_path):
    setup(tmp_path)
    guard = naabu_guard(tmp_path, extra_plays=(0,))
    quiet: set = set()
    refuse_once(guard, A, quiet, "nmap", log="ports.log")          # one nmap slot: today's confirm call
    result = run(tmp_path, guard, PROFILES["quick"], intensity=TODAY)
    confirms = [args for tool, args in guard.calls if tool == "nmap"]
    assert len(confirms) == 2, confirms                            # ONE re-call
    assert A in hosts_in(confirms[0]) and A not in hosts_in(confirms[1])
    assert result.state in ("done", "partial"), result
    assert {"item": A, "why": "quiet"} in not_checked(result)
    table = json.loads((tmp_path / "ports.json").read_text())
    assert table[A] and all(p.get("unconfirmed") for p in table[A])   # never read as confirmed


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu-extra", "nmap-extra"])
def test_an_extra_call_race_drops_the_quiet_host_and_recalls_once(tmp_path, naabu):
    setup(tmp_path)
    guard = (naabu_guard(tmp_path, extra_plays=(0,), extra_found=[]) if naabu
             else nmap_guard(tmp_path, extra_plays=(0,), extra_found=()))
    log = "naabu-extra.log" if naabu else "ports-extra.log"
    quiet: set = set()
    refuse_once(guard, A, quiet, "naabu" if naabu else "nmap", log=log)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu)
    extra = extra_calls(guard)
    assert len(extra) == 2, extra                                  # ONE re-call
    assert A in hosts_in(extra[0]) and A not in hosts_in(extra[1])
    assert result.state == "done", result
    assert {"item": A, "why": "quiet"} in not_checked(result)


# --- the review's MUST-1 / MUST-2 shapes: a no-call that is NOT "every host quiet" fails closed ------
# Review MUST-1: only an empty kept list may return None. A no_time or a second refusal must reach
# _fail_closed exactly as main's failed call does, so D (only port 80: no 22/445/3389) is auto-fragile.
# Review MUST-2: a refusal on the Z3 retry gets its one re-call and NO further retry (main's two tries).

def race_plays(guard, plays, quiet):
    """Each extra call plays the next entry: an exit code, or ("quiet", ip) = mark ip quiet and raise
    the gate's QuietRefused before any process. Every other call is the guard's own handler. Returns
    the list, so a test can assert a play was never reached."""
    base = guard.handler
    plays = list(plays)

    def handler(tool, args, log):
        if log in ("naabu-extra.log", "ports-extra.log"):
            play = plays.pop(0)
            if isinstance(play, tuple):
                quiet.add(play[1])
                raise QuietRefused(f"{play[1]}: {QUIET_WORDS}")
            return play
        return base(tool, args, log)
    guard.handler = handler
    guard.quiet_set = lambda: frozenset(quiet)
    return plays


def fallback_ips(result):
    return [f["ip"] for f in result.counts.get("auto_fragile_fallback") or []]


def test_an_extra_race_with_no_time_still_fails_closed(tmp_path, monkeypatch):
    """MUST-1 P1: the signature extra call is refused (A quiet) and the clock is past the re-call's
    floor, so none is made. It must not read as a clean pass: D is auto-fragile and the kept hosts
    read no_time."""
    setup(tmp_path)
    guard = naabu_guard(tmp_path)
    quiet: set = set()
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    race_plays(guard, [("quiet", A)], quiet)
    window = guard.handler

    def handler(tool, args, log):
        if log == "naabu-extra.log":
            clock[0] += ports.NAABU_TIMEOUT - 30      # less than RECALL_FLOOR left: no re-call
        return window(tool, args, log)
    guard.handler = handler
    result = run(tmp_path, guard, PROFILES["quick"])
    assert result.state == "partial", result
    assert D in fallback_ips(result)
    assert any(r["item"] == D and r["why"] == "no_time" for r in not_checked(result))
    assert len(extra_calls(guard)) == 1                # the refused call only, no re-call


def test_an_extra_race_refused_twice_still_fails_closed(tmp_path):
    """MUST-1 P2: the extra call is refused (A quiet), the one re-call refused (B quiet): one re-call,
    no third, and D is still auto-fragile."""
    setup(tmp_path)
    guard = naabu_guard(tmp_path)
    quiet: set = set()
    race_plays(guard, [("quiet", A), ("quiet", B)], quiet)
    result = run(tmp_path, guard, PROFILES["quick"])
    assert result.state == "partial", result
    assert D in fallback_ips(result)
    assert len(extra_calls(guard)) == 2                # the call and ONE re-call, never a third
    assert {"item": A, "why": "quiet"} in not_checked(result)
    assert {"item": B, "why": "quiet"} in not_checked(result)


def test_a_nmap_extra_race_refused_twice_still_fails_closed(tmp_path):
    """MUST-1 P5: the no-naabu path has no separate confirmation, so A/B/C keep their top-ports
    listings and only D (no signature port) is the fallback."""
    setup(tmp_path)
    guard = nmap_guard(tmp_path)
    quiet: set = set()
    race_plays(guard, [("quiet", A), ("quiet", B)], quiet)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=False)
    assert result.state == "partial", result
    assert fallback_ips(result) == [D]


def test_an_extra_race_on_the_retry_gives_one_call_no_retry_and_the_first_failure(tmp_path):
    """MUST-1 P3 + MUST-2 P4: try 0 exits 1, the retry is refused (A quiet). The one re-call runs once
    and is never retried (main's two processes at most), its failure keeps try 0's failure in the
    counts, and D is auto-fragile."""
    setup(tmp_path)
    guard = naabu_guard(tmp_path)
    quiet: set = set()
    race_plays(guard, [1, ("quiet", A), 1, 1], quiet)   # the 4th play must never be reached
    result = run(tmp_path, guard, PROFILES["quick"])
    extra = extra_calls(guard)
    assert len(extra) == 3, extra                       # try 0, the refused retry, the ONE re-call
    assert result.counts["extra_retry"] == "naabu exited 1"   # try 0's failure stays
    assert result.state == "partial" and D in fallback_ips(result)
