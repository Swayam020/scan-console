"""ports: hosts the SITE lists fragile (scope.fragile) get no signature-only port (PEN-RECS-24N-2,
DQ1). The signature ports exist so classification can spot unknown fragile devices; a host the site
already lists fragile needs none, so its extra call holds only the profile's and the site's extra
ports. A failure of that call is partial, never the auto-fragile fallback. With no site-fragile live
host every call, file and count is main's. Synthetic RFC 5737 addresses only."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, tool_infos, xhost, xport
from scanengine import autofragile, common_ports, rules
from scanengine.engagement import load_profiles
from scanengine.intensity import SCALE, TODAY
from scanengine.stages import ports

CONFIG = Path(__file__).resolve().parents[1] / "config"
SIG = autofragile.signature_ports(rules.load_layers(CONFIG / "rules.yml", None))
PROFILES = load_profiles(CONFIG / "profiles.yml")
AI = PROFILES["standard"]["extra_ports"]
COMMON = common_ports.ports()      # FIX 1: standard's first extra call only, never the site-fragile one


def common(name):
    return COMMON if PROFILES[name].get("common_ports") is True else []
FALLBACK = "signature ports not listed"
A, B, C, D = "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"
LIVE = [{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in (A, B, C, D)]
# C and D are the site's fragile hosts: one /31, so "inside a net" is tested, not a /32 match
FRAG_SCOPE = make_scope(["192.0.2.0/24"], ["192.0.2.1/32"], fragile=["192.0.2.4/31"])
ALL_FRAG = make_scope(["192.0.2.0/24"], ["192.0.2.1/32"], fragile=["192.0.2.0/29"])
# a site fragile list that holds no live host of this run
NONE_LIVE = make_scope(["192.0.2.0/24"], ["192.0.2.1/32"], fragile=["192.0.2.200/32"])
TOP = [(A, 22), (B, 445), (C, 3389), (D, 80)]          # what the top-N listing finds
# what is open beyond the top N: 9100 and 502 are signature-only, 11434 an AI port
WORLD = [(A, 9100), (B, 11434), (C, 11434), (D, 502)]
FRAG_FILES = ("naabu-extra-fragile.json", "ports-extra-fragile.xml")
FIRST_FILES = ("naabu-extra.json", "ports-extra.xml")
TORN = '{"ip": "192.0.2.5", "po'


def setup(tmp_path, rules_text=None):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    if rules_text is None:
        shutil.copy(CONFIG / "rules.yml", tmp_path / "rules.yml")
    else:
        (tmp_path / "rules.yml").write_text(rules_text)


def naabu_lines(found):
    return "".join(json.dumps({"ip": ip, "port": p, "protocol": "tcp"}) + "\n" for ip, p in found)


def xml_for(found):
    by: dict[str, list[int]] = {}
    for ip, p in found:
        by.setdefault(ip, []).append(p)
    return nmap_xml(*(xhost(ip, ports="".join(xport(p, "svc") for p in ps)) for ip, ps in by.items()))


def hosts_of(args):
    if "-host" in args:                                 # naabu: one comma-joined value
        return args[args.index("-host") + 1].split(",")
    return [a for a in args if a.startswith("192.0.2.")]


def listed(args):
    return [int(p) for p in args[args.index("-p") + 1].split(",")] if "-p" in args else []


def world_guard(tmp_path, plays=None):
    """Every tool answers from TOP (the top-N call) or TOP + WORLD (a -p call), for the hosts and
    ports it is given. `plays` maps an extra call's output file to its plays, one per try: an exit
    code, "timeout", "torn" (naabu: a 0 exit with a torn line) or "badxml" (nmap: a 0 exit, no XML)."""
    plays = {k: list(v) for k, v in (plays or {}).items()}

    def answer(args):
        given, wanted = set(hosts_of(args)), set(listed(args))
        return [(ip, p) for ip, p in [*TOP, *WORLD] if ip in given and p in wanted]

    def handler(tool, args, log):
        if tool == "naabu":
            out = args[args.index("-o") + 1]
            if out == "naabu.json":
                (tmp_path / out).write_text(naabu_lines([f for f in TOP if f[0] in hosts_of(args)]))
                return 0
            play = (plays.get(out) or [0]).pop(0)
            if play == "timeout":
                raise subprocess.TimeoutExpired("naabu", 1)
            if play == "torn":
                (tmp_path / out).write_text(naabu_lines(answer(args)) + TORN)
                return 0
            if play == 0:
                (tmp_path / out).write_text(naabu_lines(answer(args)))
            return play
        out = args[args.index("-oX") + 1]
        if "--top-ports" in args:
            (tmp_path / out).write_text(xml_for([f for f in TOP if f[0] in hosts_of(args)]))
            return 0
        if out not in plays:                              # a confirmation, or an extra call that works
            (tmp_path / out).write_text(xml_for(answer(args)))
            return 0
        play = (plays[out] or [0]).pop(0)
        if play == 0:
            (tmp_path / out).write_text(xml_for(answer(args)))
            return 0
        (tmp_path / out).write_text("<nmaprun><host")      # half-written, or not XML at all
        if play == "timeout":
            raise subprocess.TimeoutExpired("nmap", 1)
        return 0 if play == "badxml" else play
    return FakeGuard(tmp_path, handler=handler)


def run(tmp_path, guard, profile, naabu=True, scope=FRAG_SCOPE, **kw):
    tools = tool_infos("nmap", "naabu") if naabu else tool_infos("nmap")
    return ports.run(make_ctx(tmp_path, guard, profile=profile, tools=tools, scope=scope, **kw))


def saved(tmp_path):
    table = json.loads((tmp_path / "ports.json").read_text())
    return {ip: [p["port"] for p in ps] for ip, ps in table.items()}


def calls_into(guard, name):
    return [args for _, args in guard.calls if name in args]


# --- no signature-only port on a site-fragile host --------------------------------------------------

@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
@pytest.mark.parametrize("name", ["quick", "standard"])
@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_site_fragile_host_is_never_given_a_signature_only_port(tmp_path, naabu, name, intensity):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES[name], naabu=naabu, intensity=intensity)
    own = set(PROFILES[name].get("extra_ports", []))
    sig_only = set(SIG) - own
    for tool, args in guard.calls:                     # confirmations included
        if set(listed(args)) & sig_only:
            assert not {C, D} & set(hosts_of(args)), (tool, args)
    # the rest still get every signature port, and the classification its answer
    first, = calls_into(guard, FIRST_FILES[0] if naabu else FIRST_FILES[1])
    assert hosts_of(first) == [A, B] and listed(first) == [*PROFILES[name].get("extra_ports", []), *common(name), *SIG]
    table = saved(tmp_path)
    assert 9100 in table[A] and 502 not in table[D]
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_the_fragile_call_lists_the_profiles_ports_in_order(tmp_path, naabu):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu)
    call, = calls_into(guard, FRAG_FILES[0] if naabu else FRAG_FILES[1])
    assert hosts_of(call) == [C, D] and listed(call) == AI
    assert 11434 in saved(tmp_path)[C]                  # the AI port still reaches the fragile host
    assert result.counts["extra_ports_fragile"] == 1
    assert result.counts["extra_ports"] == 2            # A 9100, B 11434


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_signature_port_the_site_also_lists_still_reaches_a_site_fragile_host(tmp_path, naabu):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu, ports_extra=(502,))
    call, = calls_into(guard, FRAG_FILES[0] if naabu else FRAG_FILES[1])
    assert listed(call) == [*AI, 502]
    assert 502 in saved(tmp_path)[D]
    assert result.state == "done"


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_signature_port_the_profile_also_lists_still_reaches_a_site_fragile_host(tmp_path, naabu):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    profile = {"top_ports": 100, "extra_ports": [9100, 502]}
    run(tmp_path, guard, profile, naabu=naabu)
    call, = calls_into(guard, FRAG_FILES[0] if naabu else FRAG_FILES[1])
    assert listed(call) == [9100, 502]
    assert 502 in saved(tmp_path)[D]


# --- a failed fragile call: partial, never the fallback --------------------------------------------

FAILURES = [(True, [1, 1], "naabu exited 1"), (True, ["timeout"], "timed out"),
            (True, ["torn"], "unparsed"), (False, [1, 1], "nmap exited 1"),
            (False, ["timeout"], "timed out"), (False, ["badxml"], "unreadable XML")]


@pytest.mark.parametrize("naabu,play,said", FAILURES,
                         ids=["naabu-exit", "naabu-timeout", "naabu-torn", "nmap-exit",
                              "nmap-timeout", "nmap-badxml"])
def test_a_failed_fragile_call_is_partial_and_not_the_fallback(tmp_path, naabu, play, said):
    setup(tmp_path)
    out = FRAG_FILES[0] if naabu else FRAG_FILES[1]
    guard = world_guard(tmp_path, plays={out: play})
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu)
    assert result.state == "partial"
    assert result.counts["extra_ports_fragile"].startswith("failed:")
    assert said in result.counts["extra_ports_fragile"]
    assert "auto_fragile_fallback" not in result.counts and FALLBACK not in result.reason
    assert "site-fragile" in result.reason
    assert len(calls_into(guard, out)) == (2 if play == [1, 1] else 1)   # one retry, on an exit only
    # the first call's results stand; the fragile hosts keep their top-N ports, nothing of the call
    assert result.counts["extra_ports"] == 2
    assert saved(tmp_path) == {A: [22, 9100], B: [445, 11434], C: [3389], D: [80]}
    if not naabu:
        assert not (tmp_path / out).exists()          # set aside, never merged


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_fragile_call_that_works_on_its_retry_is_done(tmp_path, naabu):
    setup(tmp_path)
    out = FRAG_FILES[0] if naabu else FRAG_FILES[1]
    guard = world_guard(tmp_path, plays={out: [1, 0]})
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu)
    assert result.state == "done"
    assert "exited 1" in result.counts["extra_fragile_retry"]
    assert "extra_retry" not in result.counts
    assert 11434 in saved(tmp_path)[C]


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_both_extra_calls_failing_is_the_fallback_and_says_both(tmp_path, naabu):
    setup(tmp_path)
    first, frag = (FIRST_FILES[0], FRAG_FILES[0]) if naabu else (FIRST_FILES[1], FRAG_FILES[1])
    guard = world_guard(tmp_path, plays={first: [1, 1], frag: [1, 1]})
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu)
    assert result.state == "partial" and FALLBACK in result.reason and "site-fragile" in result.reason
    assert result.counts["extra_ports"].startswith("failed:")
    assert result.counts["extra_ports_fragile"].startswith("failed:")


# --- no site-fragile live host: main's calls, files and counts, byte for byte ----------------------

def main_naabu_calls():
    return [("naabu", ["-host", f"{A},{B},{C},{D}", "-top-ports", "1000", "-s", "c", "-json",
                       "-silent", "-nc", "-o", "naabu.json"]),
            ("naabu", ["-host", f"{A},{B},{C},{D}", "-p", ",".join(map(str, [*AI, *COMMON, *SIG])), "-s", "c",
                       "-json", "-silent", "-nc", "-o", "naabu-extra.json"]),
            ("nmap", ["-sT", "-Pn", "-n", "-p", "22,80,445,502,3389,9100,11434", "--max-retries", "1",
                      "--stats-every", "30s", A, B, C, D, "-oX", "ports.xml"])]


def main_nmap_calls():
    return [("nmap", ["-sT", "-Pn", "-n", "--top-ports", "1000", "--max-retries", "1",
                      "--stats-every", "30s", A, B, C, D, "-oX", "ports.xml"]),
            ("nmap", ["-sT", "-Pn", "-n", "-p", ",".join(map(str, [*AI, *COMMON, *SIG])), "--max-retries", "1",
                      "--stats-every", "30s", A, B, C, D, "-oX", "ports-extra.xml"])]


MAIN = {True: (main_naabu_calls, ["naabu.log", "naabu-extra.log", "ports.log"],
               ["hosts.json", "naabu.json", "naabu-extra.json", "ports.json", "ports.xml", "rules.yml"],
               {"hosts": 4, "with_open": 4, "open_ports": 8, "scanner": "naabu+nmap", "unparsed": 0,
                "extra_ports": 4}),
        False: (main_nmap_calls, ["ports.log", "ports-extra.log"],
                ["hosts.json", "ports-extra.xml", "ports.json", "ports.xml", "rules.yml"],
                {"hosts": 4, "with_open": 4, "open_ports": 8, "scanner": "nmap", "extra_ports": 4})}


@pytest.mark.parametrize("scope", [None, NONE_LIVE], ids=["no-fragile-list", "none-live"])
@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_no_site_fragile_live_host_is_mains_calls_files_and_counts(tmp_path, naabu, scope):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu, scope=scope)
    calls, logs, files, counts = MAIN[naabu]
    assert guard.calls == calls()
    assert guard.logs == logs
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(files)
    assert result.state == "done" and result.counts == counts


# --- only site-fragile live hosts: no first extra call ---------------------------------------------

@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_only_site_fragile_hosts_make_no_first_extra_call(tmp_path, naabu):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu, scope=ALL_FRAG)
    assert calls_into(guard, FIRST_FILES[0]) == calls_into(guard, FIRST_FILES[1]) == []
    call, = calls_into(guard, FRAG_FILES[0] if naabu else FRAG_FILES[1])
    assert hosts_of(call) == [A, B, C, D] and listed(call) == AI
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts
    assert "extra_ports" not in result.counts and result.counts["extra_ports_fragile"] == 2


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_only_site_fragile_hosts_and_a_failed_call_is_no_fallback(tmp_path, naabu):
    setup(tmp_path)
    out = FRAG_FILES[0] if naabu else FRAG_FILES[1]
    guard = world_guard(tmp_path, plays={out: [1, 1]})
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu, scope=ALL_FRAG)
    assert result.state == "partial" and "auto_fragile_fallback" not in result.counts
    assert saved(tmp_path) == {A: [22], B: [445], C: [3389], D: [80]}


BROKEN = "fragile:\n  - id: printer-ports\n    when: {}\n"


@pytest.mark.parametrize("scope", [FRAG_SCOPE, ALL_FRAG], ids=["mixed", "all-fragile"])
@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_broken_ruleset_is_still_the_fallback_with_one_call_over_all(tmp_path, naabu, scope):
    """A broken ruleset leaves only the profile's and the site's ports, the list a site-fragile
    host may get anyway: one call over every live host, as on main, and the fallback holds."""
    setup(tmp_path, rules_text=BROKEN)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["standard"], naabu=naabu, scope=scope)
    call, = calls_into(guard, FIRST_FILES[0] if naabu else FIRST_FILES[1])
    assert hosts_of(call) == [A, B, C, D] and listed(call) == AI
    assert calls_into(guard, FRAG_FILES[0]) == calls_into(guard, FRAG_FILES[1]) == []
    assert result.state == "partial" and FALLBACK in result.reason
    assert result.counts["signature_ports"].startswith("failed: ")
    assert "extra_ports_fragile" not in result.counts


# --- quick: no AI and no site ports, so site-fragile hosts get no extra call at all -------------

@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
@pytest.mark.parametrize("scope", [FRAG_SCOPE, ALL_FRAG], ids=["mixed", "all-fragile"])
def test_quick_gives_site_fragile_hosts_no_extra_call(tmp_path, naabu, scope):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["quick"], naabu=naabu, scope=scope)
    assert calls_into(guard, FRAG_FILES[0]) == calls_into(guard, FRAG_FILES[1]) == []
    for name in FIRST_FILES:
        for args in calls_into(guard, name):
            assert not {C, D} & set(hosts_of(args))
    if scope is ALL_FRAG:
        assert calls_into(guard, FIRST_FILES[0]) == calls_into(guard, FIRST_FILES[1]) == []
    assert "extra_ports_fragile" not in result.counts
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


def test_full_with_naabu_still_makes_no_extra_call(tmp_path):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["full"])
    for name in (*FIRST_FILES, *FRAG_FILES):
        assert calls_into(guard, name) == []
    # naabu listed every port on every host, so the union reaches no host on a port it was not
    # listed on: main's one confirmation, no site-fragile split (review m2)
    confirm, = [args for tool, args in guard.calls if tool == "nmap"]
    assert confirm[-2:] == ["-oX", "ports.xml"] and hosts_of(confirm) == [A, B, C, D]
    assert [tool for tool, _ in guard.calls] == ["naabu", "nmap"]
    assert result.state == "done" and "extra_ports_fragile" not in result.counts


# --- one nmap slot (`today`): the site-fragile hosts are confirmed on their own ports -------------

def test_today_confirms_site_fragile_hosts_in_their_own_call(tmp_path):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    result = run(tmp_path, guard, PROFILES["standard"], intensity=TODAY)
    confirms = [(args, log) for (tool, args), log in zip(guard.calls, guard.logs) if tool == "nmap"]
    assert confirms == [
        (["-sT", "-Pn", "-n", "-p", "22,445,9100,11434", "--max-retries", "1", "--stats-every", "30s",
          A, B, "-oX", "ports.xml"], "ports.log"),
        (["-sT", "-Pn", "-n", "-p", "80,3389,11434", "--max-retries", "1", "--stats-every", "30s",
          C, D, "-oX", "ports-fragile.xml"], "ports-fragile.log")]
    assert saved(tmp_path) == {A: [22, 9100], B: [445, 11434], C: [3389, 11434], D: [80]}
    assert result.state == "done"


def test_today_a_failed_site_fragile_confirmation_fails_the_stage_as_one_call_did(tmp_path):
    setup(tmp_path)
    inner = world_guard(tmp_path).handler

    def handler(tool, args, log):
        return 1 if log == "ports-fragile.log" else inner(tool, args, log)
    result = run(tmp_path, FakeGuard(tmp_path, handler=handler), PROFILES["standard"],
                 intensity=TODAY)
    assert result.state == "failed" and "nmap exited 1" in result.reason


@pytest.mark.parametrize("scope", [ALL_FRAG, None], ids=["only-fragile", "none-fragile"])
def test_today_one_confirmation_when_only_one_kind_of_host_has_a_port(tmp_path, scope):
    setup(tmp_path)
    guard = world_guard(tmp_path)
    run(tmp_path, guard, PROFILES["standard"], intensity=TODAY, scope=scope)
    confirms = [log for (tool, _), log in zip(guard.calls, guard.logs) if tool == "nmap"]
    assert confirms == ["ports.log"]


def test_derive_reads_the_site_fragile_confirmation_and_extra_xml(tmp_path):
    (tmp_path / "ports.xml").write_text(xml_for([(A, 22)]))
    (tmp_path / "ports-fragile.xml").write_text(xml_for([(C, 3389)]))
    (tmp_path / "ports-extra.xml").write_text(xml_for([(A, 9100)]))
    (tmp_path / "ports-extra-fragile.xml").write_text(xml_for([(C, 11434), (D, 7860)]))
    ports.derive(tmp_path)
    assert saved(tmp_path) == {A: [22, 9100], C: [3389, 11434], D: [7860]}


# --- review fix round ---------------------------------------------------------------------------

@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_a_stray_row_for_a_site_fragile_host_in_the_first_file_is_never_confirmed(tmp_path,
                                                                                  intensity):
    """S1: the first extra call's file holds a row for site-fragile C on 502, an address that
    call was not given. Only the addresses a call was given are merged, so no nmap call lists
    502 for C and ports.json does not hold it."""
    setup(tmp_path)
    inner = world_guard(tmp_path).handler

    def handler(tool, args, log):
        rc = inner(tool, args, log)
        if tool == "naabu" and "naabu-extra.json" in args:
            with (tmp_path / "naabu-extra.json").open("a") as f:
                f.write(naabu_lines([(C, 502)]))
        return rc
    guard = FakeGuard(tmp_path, handler=handler)
    result = run(tmp_path, guard, PROFILES["standard"], intensity=intensity)
    for tool, args in guard.calls:
        if tool == "nmap" and C in hosts_of(args):
            assert 502 not in listed(args), args
    assert 502 not in saved(tmp_path)[C]
    assert result.state == "done"


def test_a_failed_confirmation_group_and_a_failed_fragile_call_keep_both_reasons(tmp_path):
    """m5: the confirmation group's reason (PORTS-FAIL-1) is kept, the site-fragile call's is
    added after it, and the failed groups stay in the counts."""
    setup(tmp_path)
    inner = world_guard(tmp_path, plays={FRAG_FILES[0]: [1, 1]}).handler

    def handler(tool, args, log):
        if tool == "nmap" and A in hosts_of(args):     # A's confirmation group fails
            return 2
        return inner(tool, args, log)
    result = run(tmp_path, FakeGuard(tmp_path, handler=handler), PROFILES["standard"],
                 intensity=SCALE)
    assert result.state == "partial"
    first, _, second = result.reason.partition("; the profile's and the site's extra ports")
    assert first.startswith("nmap confirmation failed for 1 port group(s)")
    assert second and "site-fragile" in second
    assert result.counts["failed_groups"] and result.counts["extra_ports_fragile"].startswith("failed:")
    assert "auto_fragile_fallback" not in result.counts
