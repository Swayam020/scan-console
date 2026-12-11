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


def setup(tmp_path, rules_text=None, live=None):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE if live is None else live))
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
    """The ports a -p value names, a range ("30000-32767", 347) spelled out."""
    out: list[int] = []
    for part in (args[args.index("-p") + 1].split(",") if "-p" in args else []):
        low, _, high = part.partition("-")
        out.extend(range(int(low), int(high or low) + 1))
    return out


def world_guard(tmp_path, plays=None, top=None, world=None):
    """Every tool answers from TOP (the top-N call) or TOP + WORLD (a -p call), for the hosts and
    ports it is given. `plays` maps an extra call's output file to its plays, one per try: an exit
    code, "timeout", "torn" (naabu: a 0 exit with a torn line) or "badxml" (nmap: a 0 exit, no XML).
    `top` / `world` replace TOP / WORLD (347's k8s hosts)."""
    plays = {k: list(v) for k, v in (plays or {}).items()}
    top = TOP if top is None else top
    world = WORLD if world is None else world

    def answer(args):
        given, wanted = set(hosts_of(args)), set(listed(args))
        return [(ip, p) for ip, p in [*top, *world] if ip in given and p in wanted]

    def handler(tool, args, log):
        if tool == "naabu":
            out = args[args.index("-o") + 1]
            if out == "naabu.json":
                (tmp_path / out).write_text(naabu_lines([f for f in top if f[0] in hosts_of(args)]))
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
            (tmp_path / out).write_text(xml_for([f for f in top if f[0] in hosts_of(args)]))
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


# --- 347: Kubernetes NodePorts 30000-32767, only on a host where 6443 or 10250 is listed ------------

E = "192.0.2.6"                    # one more host the site does not list fragile, with no k8s port
K8S_LIVE = [*LIVE, {"ip": E, "mac": "", "seen_by": "tcp"}]
K8S_TOP = [*TOP, (E, 443)]
# A shows the API server port, B the kubelet's, C (site-fragile under FRAG_SCOPE) the API server too; each answers on
# one NodePort. E has a port of that range open but no k8s port: nothing may ever ask E about it.
K8S_WORLD = [*WORLD, (A, 6443), (A, 30080), (B, 10250), (B, 31000), (C, 6443), (C, 30090), (E, 32000)]
NODEPORT_FILE = "naabu-extra-nodeports.json"
NODEPORTS = set(range(30000, 32768))


def nodeport_argv(hosts):
    return ["-host", ",".join(hosts), "-p", "30000-32767", "-s", "c", "-json", "-silent", "-nc", "-o", NODEPORT_FILE]


def k8s_run(tmp_path, guard, profile=None, rules_text=None, **kw):
    setup(tmp_path, rules_text, live=K8S_LIVE)
    return run(tmp_path, guard, profile or PROFILES["standard"], **kw)


def k8s_guard(tmp_path, plays=None, top=None):
    return world_guard(tmp_path, plays, top=K8S_TOP if top is None else top, world=K8S_WORLD)


def nodeport_calls(guard):
    return [(args, log) for (_, args), log in zip(guard.calls, guard.logs) if NODEPORT_FILE in args]


def no_nodeport_outside(guard, hosts):
    """No call of the stage names a NodePort-range port for any host outside `hosts`."""
    for tool, args in guard.calls:
        if set(listed(args)) & NODEPORTS:
            assert set(hosts_of(args)) <= set(hosts), (tool, args)


# T1: the call reaches the hosts whose listing shows 6443 or 10250, never a site-fragile one
@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
@pytest.mark.parametrize("name,extras,scope,want,opened", [
    ("standard", (), FRAG_SCOPE, [A, B], 2),          # 6443 / 10250 through the common ports; C site-fragile: never
    ("standard", (), None, [A, B, C], 3),             # no site fragile list: C's 6443 makes it a k8s host too
    ("quick", (6443,), FRAG_SCOPE, [A], 1),           # a site's 6443 extra; quick never lists B's 10250
], ids=["standard-site-fragile", "standard-no-fragile-list", "quick-site-extra"])
def test_the_nodeport_call_reaches_only_the_hosts_showing_a_k8s_port(tmp_path, name, extras, scope, want, opened,
                                                                     intensity):
    guard = k8s_guard(tmp_path)
    result = k8s_run(tmp_path, guard, PROFILES[name], scope=scope, ports_extra=extras, intensity=intensity)
    assert nodeport_calls(guard) == [(nodeport_argv(want), "naabu-extra-nodeports.log")]
    no_nodeport_outside(guard, want)
    table = saved(tmp_path)
    assert {ip: sorted(set(ps) & NODEPORTS) for ip, ps in table.items() if set(ps) & NODEPORTS} == {
        ip: [p for i, p in K8S_WORLD if i == ip and p in NODEPORTS] for ip in want}
    assert result.counts["nodeport_ports"] == opened and result.counts["nodeport_hosts"] == len(want)
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts
    assert "nodeport_stray" not in result.counts and "nodeport_retry" not in result.counts
    assert guard.grammar_refusals == []                # r1 G6: "-p 30000-32767" passes the real naabu grammar


def test_an_auto_fragile_host_never_gets_the_nodeport_call(tmp_path):
    """r1 nit 5: the trigger reads scope.is_fragile (site AND auto), so a recorded auto-fragile mark (a resumed
    stage) keeps a host out of the call too."""
    guard = k8s_guard(tmp_path)
    result = k8s_run(tmp_path, guard, scope=FRAG_SCOPE.with_auto_fragile([A]))
    assert nodeport_calls(guard) == [(nodeport_argv([B]), "naabu-extra-nodeports.log")]
    no_nodeport_outside(guard, [B])
    assert result.counts["nodeport_hosts"] == 1 and result.counts["nodeport_ports"] == 1


def test_a_non_quiet_refusal_of_the_nodeport_call_fails_the_stage(tmp_path):
    """r1 G7 (the accepted PEN: Q): a guard refusal other than the quiet race propagates, as on the other extra
    calls: the stage fails, closed."""
    guard = k8s_guard(tmp_path)
    inner = guard.handler

    def handler(tool, args, log):
        if NODEPORT_FILE in args:
            raise ports.Refused("naabu: refused by the guard")
        return inner(tool, args, log)
    guard.handler = handler
    with pytest.raises(ports.Refused):
        k8s_run(tmp_path, guard)


@pytest.mark.parametrize("scope", [FRAG_SCOPE, None], ids=["site-fragile", "no-fragile-list"])
def test_a_broken_ruleset_makes_no_nodeport_call(tmp_path, scope):
    """347 MF-1: a broken ruleset puts the site-fragile hosts into the one extra call (frag = []); the NodePort call
    must not follow them there, and classification fails closed anyway: no call at all."""
    guard = k8s_guard(tmp_path)
    result = k8s_run(tmp_path, guard, PROFILES["quick"], rules_text=BROKEN, scope=scope, ports_extra=(6443,))
    assert 6443 in saved(tmp_path)[A]                  # the trigger was listed, yet no call
    assert nodeport_calls(guard) == [] and not any(set(listed(a)) & NODEPORTS for _, a in guard.calls)
    # r1 F5: a k8s host was seen, so the count says why it was not checked
    assert {k: v for k, v in result.counts.items() if k.startswith("nodeport")} == {
        "nodeport_ports": "not checked: rules unreadable"}
    assert result.state == "partial" and FALLBACK in result.reason


# T2: no k8s host / full with naabu / nmap-only: no call, counts as stated
def test_full_with_naabu_makes_no_nodeport_call(tmp_path):
    guard = k8s_guard(tmp_path, top=[*K8S_TOP, (A, 6443), (B, 10250)])
    result = k8s_run(tmp_path, guard, PROFILES["full"])
    assert 6443 in saved(tmp_path)[A]
    assert nodeport_calls(guard) == [] and [tool for tool, _ in guard.calls] == ["naabu", "nmap"]
    assert not {k for k in result.counts if k.startswith("nodeport")}


def test_no_k8s_host_makes_no_nodeport_call(tmp_path):
    guard = world_guard(tmp_path, top=K8S_TOP)
    result = k8s_run(tmp_path, guard)
    assert nodeport_calls(guard) == []
    assert not {k for k in result.counts if k.startswith("nodeport")}


@pytest.mark.parametrize("scope,extras,rules_text,said", [
    (FRAG_SCOPE, (), None, "not checked: needs naabu"),
    (ALL_FRAG, (6443,), None, None),                   # r1 G2: A and C list 6443 in their own call, both site-fragile
    (FRAG_SCOPE, (6443,), "BROKEN", "not checked: rules unreadable")],
    ids=["k8s-host", "only-site-fragile-k8s", "broken-ruleset"])
def test_the_nmap_only_path_makes_no_nodeport_call_and_says_so(tmp_path, scope, extras, rules_text, said):
    guard = k8s_guard(tmp_path)
    result = k8s_run(tmp_path, guard, PROFILES["quick"] if extras else None, rules_text=rules_text and BROKEN,
                     naabu=False, scope=scope, ports_extra=extras)
    assert [a for _, a in guard.calls if set(listed(a)) & NODEPORTS] == []
    if scope is ALL_FRAG:                              # the trigger WAS listed: only the site-fragile test keeps it out
        assert 6443 in saved(tmp_path)[A] and 6443 in saved(tmp_path)[C]
    assert result.counts.get("nodeport_ports") == said
    assert "nodeport_hosts" not in result.counts


# T3: the quiet set is read again right before the call
def test_a_quiet_mark_before_the_nodeport_call_drops_the_host(tmp_path):
    guard = k8s_guard(tmp_path)
    quiet: set = set()
    inner = guard.handler

    def handler(tool, args, log):
        if "naabu-extra.json" in args:
            quiet.add(A)                               # lands while the first extra call runs
        return inner(tool, args, log)
    guard.handler, guard.quiet_set = handler, lambda: frozenset(quiet)
    result = k8s_run(tmp_path, guard)
    assert nodeport_calls(guard) == [(nodeport_argv([B]), "naabu-extra-nodeports.log")]
    no_nodeport_outside(guard, [B])
    assert {"item": A, "why": "quiet"} in result.counts["not_checked"]
    assert result.counts["nodeport_hosts"] == 1


def test_an_unreadable_quiet_set_before_the_nodeport_call_makes_no_call_and_is_not_the_fallback(tmp_path):
    guard = k8s_guard(tmp_path)
    broken = {"now": False}
    inner = guard.handler

    def handler(tool, args, log):
        if FRAG_FILES[0] in args:                      # the set goes unreadable after the site-fragile call
            broken["now"] = True
        return inner(tool, args, log)

    def quiet_set():
        if broken["now"]:
            raise OSError("quiet set unreadable")
        return frozenset()
    guard.handler, guard.quiet_set = handler, quiet_set
    result = k8s_run(tmp_path, guard)
    assert nodeport_calls(guard) == [] and broken["now"]
    assert result.counts["nodeport_ports"] == "not checked: quiet set unreadable"
    # its own `unreadable` list: the first call's re-read was readable, so no signature fallback
    assert "auto_fragile_fallback" not in result.counts and FALLBACK not in (result.reason or "")


# T4: a failed call: the stage stays done, its own words, never the fallback, nothing of it merged
@pytest.mark.parametrize("play,said,tries,more", [
    ([1, 1], "failed: naabu exited 1", 2, {"nodeport_retry": "naabu exited 1"}),
    (["timeout"], "failed: timed out", 1, {}),
    (["torn"], "failed: 1 unparsed line(s)", 1, {"nodeport_unparsed": 1})], ids=["exit", "timeout", "torn"])
def test_a_failed_nodeport_call_is_counted_in_its_own_words_and_is_not_the_fallback(tmp_path, play, said, tries,
                                                                                    more):
    guard = k8s_guard(tmp_path, plays={NODEPORT_FILE: play})
    result = k8s_run(tmp_path, guard)
    assert result.state == "done" and result.counts["nodeport_ports"].startswith(said)
    # r1 G5: the call WAS made on both hosts; its own keys and nothing more
    assert {k: v for k, v in result.counts.items() if k.startswith("nodeport_") and k != "nodeport_ports"} == {
        "nodeport_hosts": 2, **more}
    assert "auto_fragile_fallback" not in result.counts and FALLBACK not in json.dumps(result.counts)
    assert len(nodeport_calls(guard)) == tries
    assert not {p for ps in saved(tmp_path).values() for p in ps} & NODEPORTS
    no_nodeport_outside(guard, [A, B])


def test_a_nodeport_call_that_works_on_its_retry_keeps_the_first_failure(tmp_path):
    """r1 G4: exit 1, then 0: the ports merge and the first failure stays in the counts (Appendix J)."""
    guard = k8s_guard(tmp_path, plays={NODEPORT_FILE: [1, 0]})
    result = k8s_run(tmp_path, guard)
    assert len(nodeport_calls(guard)) == 2 and result.state == "done"
    assert {k: v for k, v in result.counts.items() if k.startswith("nodeport_")} == {
        "nodeport_ports": 2, "nodeport_hosts": 2, "nodeport_retry": "naabu exited 1"}
    assert 30080 in saved(tmp_path)[A] and 31000 in saved(tmp_path)[B]


# r1 F1: nodeport_hosts counts the hosts the call really covered; a race that left none says "not checked"
@pytest.mark.parametrize("quiet_after,want_hosts,counts", [
    ({A, B}, [], {"nodeport_ports": "not checked: every host went quiet"}),
    ({A}, [B], {"nodeport_ports": 1, "nodeport_hosts": 1})], ids=["every-host-quiet", "some-hosts-quiet"])
def test_a_quiet_race_on_the_nodeport_call_counts_only_the_hosts_called(tmp_path, quiet_after, want_hosts, counts):
    from scanengine.guard import QuietRefused
    guard = k8s_guard(tmp_path)
    inner = guard.handler
    quiet: set = set()

    def handler(tool, args, log):
        if NODEPORT_FILE in args and not quiet:        # the first try is refused, the mark lands with it
            quiet.update(quiet_after)
            raise QuietRefused(f"{sorted(quiet_after)[0]}: the device is quiet: no further checks")
        return inner(tool, args, log)
    guard.handler, guard.quiet_set = handler, lambda: frozenset(quiet)
    result = k8s_run(tmp_path, guard)
    assert [hosts_of(a) for a, _ in nodeport_calls(guard)][1:] == ([want_hosts] if want_hosts else [])
    assert {k: v for k, v in result.counts.items() if k.startswith("nodeport_")} == counts
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts


def test_a_nodeport_race_failure_names_the_nodeports_not_the_signature_ports(tmp_path):
    from scanengine.guard import QuietRefused
    guard = k8s_guard(tmp_path)
    inner = guard.handler

    def handler(tool, args, log):
        if NODEPORT_FILE in args:                      # refused on the call and on its one re-call
            raise QuietRefused("192.0.2.9: the device is quiet: no further checks")
        return inner(tool, args, log)
    guard.handler, guard.quiet_set = handler, lambda: frozenset()
    result = k8s_run(tmp_path, guard)
    assert result.counts["nodeport_ports"] == "failed: NodePorts not listed (quiet race: quiet_refused)"
    assert result.state == "done" and "auto_fragile_fallback" not in result.counts
    assert "nodeport_hosts" not in result.counts       # r1 F1: no call was made


# only what the NodePort call asked is merged: a port outside 30000-32767 (either side of an edge, or a signature
# port) on a k8s host, or any row for a host the call was not given (site-fragile C, non-k8s E)
@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
@pytest.mark.parametrize("stray", [(A, 8080), (A, 29999), (A, 32768), (A, 502), (C, 30090), (E, 32000)],
                         ids=["k8s-8080", "k8s-29999", "k8s-32768", "k8s-signature-502", "site-fragile-C",
                              "non-k8s-E"])
def test_a_stray_row_in_the_nodeport_file_is_never_confirmed(tmp_path, stray, intensity):
    guard = k8s_guard(tmp_path)
    inner = guard.handler

    def handler(tool, args, log):
        rc = inner(tool, args, log)
        if tool == "naabu" and NODEPORT_FILE in args:
            with (tmp_path / NODEPORT_FILE).open("a") as f:
                f.write(naabu_lines([stray]))
        return rc
    guard.handler = handler
    result = k8s_run(tmp_path, guard, scope=FRAG_SCOPE, intensity=intensity)
    ip, port = stray
    assert nodeport_calls(guard) == [(nodeport_argv([A, B]), "naabu-extra-nodeports.log")]
    for tool, args in guard.calls:
        if tool == "nmap" and ip in hosts_of(args):
            assert port not in listed(args), args
    assert port not in saved(tmp_path).get(ip, [])
    assert result.counts["nodeport_ports"] == 2 and result.state == "done"   # A's 30080 and B's 31000 only
    assert result.counts["nodeport_stray"] == 1        # r1 F2: the dropped row is counted


# item 8: the estimate is revised BEFORE the call, from the formula's bound, never the time it took
@pytest.mark.parametrize("intensity,bound", [(TODAY, 19), (SCALE, 139)], ids=["today", "scale"])
def test_the_estimate_is_revised_before_the_nodeport_call(tmp_path, intensity, bound):
    """2 k8s hosts x 2,768 ports: TODAY naabu_rate min(300, 300 x 2) = 300 -> ceil(18.45) = 19 s;
    SCALE min(1000, 20 x 2) = 40 -> ceil(138.4) = 139 s; added to the stage-start estimate."""
    setup(tmp_path, live=K8S_LIVE)
    guard = k8s_guard(tmp_path)
    order: list = []
    inner = guard.handler

    def handler(tool, args, log):
        order.append(log)
        return inner(tool, args, log)
    guard.handler = handler
    ctx = make_ctx(tmp_path, guard, profile=PROFILES["standard"], tools=tool_infos("nmap", "naabu"),
                   scope=FRAG_SCOPE, intensity=intensity)
    ctx.revise_estimate = lambda seconds, **kw: order.append(("revise", seconds, kw))
    ports.run(ctx)
    revise = [o for o in order if isinstance(o, tuple)]
    assert revise == [("revise", bound, {"add_to_start": True, "label": "nodeports"})]
    assert order.index(revise[0]) == order.index("naabu-extra-nodeports.log") - 1


def revised_bound(tmp_path, live, hosts, intensity=TODAY, raises=False):
    """What the ports stage revises its estimate by for a NodePort call over `hosts` hosts, with the guard's live
    values `live` (None: a guard with no current_intensity; `raises`: one whose read raises)."""
    got: list = []
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), intensity=intensity)
    if live is not None or raises:
        def current():
            if raises:
                raise RuntimeError("no live values")
            return live
        ctx.guard.current_intensity = current
    ctx.revise_estimate = lambda seconds, **kw: got.append(seconds)
    ports._nodeport_estimate(ctx, hosts)
    return got


def test_the_nodeport_bound_reads_the_guards_live_rate(tmp_path):
    """r1 MINOR 2: the guard injects -rate from its live values (a self-fix may have cut them), so the bound does
    too: 2 hosts, port_rate cut to 75 -> min(75, 300 x 2) = 75 -> ceil(5,536 / 75) = 74 s (the start values: 19 s)."""
    from dataclasses import replace as dc_replace
    assert revised_bound(tmp_path, None, 2) == [19]
    assert revised_bound(tmp_path, dc_replace(TODAY, port_rate=75), 2) == [74]
    assert revised_bound(tmp_path, None, 2, raises=True) == []       # unreadable live values: no revision (loud)
    assert revised_bound(tmp_path, "not an Intensity", 2) == []      # nor values it cannot read as an Intensity


@pytest.mark.parametrize("hosts,want", [(195, 1800), (196, 1800), (4000, 1800), (100, 923)])
def test_the_nodeport_bound_never_passes_the_calls_own_ceiling(tmp_path, hosts, want):
    """r1 MINOR 1: the call cannot run past NAABU_TIMEOUT (1,800 s), so the bound is capped there: 4,000 hosts under
    today would be ceil(4,000 x 2,768 / 300) = 36,907 s; 195 hosts: ceil(1,799.2) = 1,800; 100 hosts: 923."""
    assert revised_bound(tmp_path, None, hosts) == [want]


# T6: today's one-slot confirmation: NodePorts only to the k8s hosts, the site-fragile hosts on their own ports
def confirms(guard):
    return [(args, log) for (tool, args), log in zip(guard.calls, guard.logs) if tool == "nmap"]


def confirm_argv(ports_, hosts, xml):
    return ["-sT", "-Pn", "-n", "-p", ",".join(map(str, ports_)), "--max-retries", "1", "--stats-every", "30s",
            *hosts, "-oX", xml]


TODAY_CONFIRMS = {
    "site-fragile": [
        (confirm_argv([443], [E], "ports.xml"), "ports.log"),
        (confirm_argv([80, 3389, 11434], [C, D], "ports-fragile.xml"), "ports-fragile.log"),
        (confirm_argv([22, 445, 6443, 9100, 10250, 11434, 30080, 31000], [A, B], "ports-k8s.xml"), "ports-k8s.log")],
    "no-site-fragile": [
        (confirm_argv([80, 443, 502], [D, E], "ports.xml"), "ports.log"),          # D: 502 by the first call
        (confirm_argv([22, 445, 3389, 6443, 9100, 10250, 11434, 30080, 30090, 31000], [A, B, C], "ports-k8s.xml"),
         "ports-k8s.log")]}


@pytest.mark.parametrize("scope,key", [(FRAG_SCOPE, "site-fragile"), (None, "no-site-fragile")],
                         ids=["site-fragile", "no-site-fragile"])
def test_today_confirms_the_k8s_hosts_in_their_own_call(tmp_path, scope, key):
    guard = k8s_guard(tmp_path)
    result = k8s_run(tmp_path, guard, scope=scope, intensity=TODAY)
    (call, _), = nodeport_calls(guard)
    k8s = set(hosts_of(call))
    fragile = {C, D} if scope is FRAG_SCOPE else set()
    own = {ip: {p for i, p in [*K8S_TOP, *K8S_WORLD] if i == ip} for ip in (A, B, C, D, E)}
    for args, _ in confirms(guard):
        hosts, sent = set(hosts_of(args)), set(listed(args))
        if hosts - k8s:                                # no non-k8s host is asked about a NodePort
            assert not sent & NODEPORTS, args
        if hosts & fragile:                            # a site-fragile host only ever with its own ports
            assert hosts <= fragile and sent <= set().union(*(own[ip] for ip in fragile)), args
    assert confirms(guard) == TODAY_CONFIRMS[key]
    assert 30080 in saved(tmp_path)[A] and 32000 not in saved(tmp_path)[E]
    assert result.state == "done"


# r1 F3: with the one-slot confirmation split, the reason names the failing call's log
@pytest.mark.parametrize("bad", ["ports-k8s.log", "ports.log", "ports-fragile.log"])
def test_today_a_failed_k8s_confirmation_fails_the_stage_as_one_call_did(tmp_path, bad):
    inner = k8s_guard(tmp_path).handler

    def handler(tool, args, log):
        return 1 if log == bad else inner(tool, args, log)
    result = k8s_run(tmp_path, FakeGuard(tmp_path, handler=handler), intensity=TODAY)
    assert result.state == "failed" and result.reason == f"nmap exited 1 ({bad})"


# r1 G1 (safety): site-fragile and k8s hosts open, NO other host: two calls, never a collapse into one that would send
# the k8s hosts' NodePorts and signature ports to C and D
def test_today_site_fragile_and_k8s_hosts_with_no_other_host_are_two_calls(tmp_path):
    guard = k8s_guard(tmp_path, top=TOP)               # E is live with nothing open
    result = k8s_run(tmp_path, guard, scope=FRAG_SCOPE, intensity=TODAY)
    assert confirms(guard) == [
        (confirm_argv([80, 3389, 11434], [C, D], "ports-fragile.xml"), "ports-fragile.log"),
        (confirm_argv([22, 445, 6443, 9100, 10250, 11434, 30080, 31000], [A, B], "ports-k8s.xml"), "ports-k8s.log")]
    own = {ip: {p for i, p in [*TOP, *K8S_WORLD] if i == ip} for ip in (C, D)}
    for args, _ in confirms(guard):
        if set(hosts_of(args)) & {C, D}:
            assert set(listed(args)) <= own[C] | own[D] and not set(listed(args)) & NODEPORTS, args
    assert result.state == "done" and 30080 in saved(tmp_path)[A]


def test_today_k8s_hosts_alone_are_mains_one_call(tmp_path):
    """Only k8s hosts have an open port (no site-fragile host, no other): one ports.xml call, as main makes."""
    world = [(A, 6443), (A, 30080), (B, 10250), (B, 31000)]
    guard = world_guard(tmp_path, top=[(A, 22), (B, 445)], world=world)
    result = k8s_run(tmp_path, guard, scope=None, intensity=TODAY)
    assert nodeport_calls(guard) == [(nodeport_argv([A, B]), "naabu-extra-nodeports.log")]
    assert confirms(guard) == [(confirm_argv([22, 445, 6443, 10250, 30080, 31000], [A, B], "ports.xml"), "ports.log")]
    assert result.state == "done"


def test_derive_reads_the_k8s_confirmation(tmp_path):
    (tmp_path / "ports.xml").write_text(xml_for([(E, 443)]))
    (tmp_path / "ports-fragile.xml").write_text(xml_for([(C, 3389)]))
    (tmp_path / "ports-k8s.xml").write_text(xml_for([(A, 6443), (A, 30080)]))
    ports.derive(tmp_path)
    assert saved(tmp_path) == {E: [443], C: [3389], A: [6443, 30080]}
