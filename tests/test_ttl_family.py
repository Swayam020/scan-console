"""Task 6: an OS-family hint from the ping TTL, kept as the guess it is.

What is tested: the one ping call the allow-only grammar accepts, what a reply's TTL maps to, and
what that leaves in `hosts.json` and on an inventory device. A version scanner prints Linux /
Windows / NetworkDevice off the TTL; we keep the same cheap hint and never let it read as a role or
an OS another stage settled. No network: a FakeGuard plays the sweep and every ping.
"""
import json
import re
import subprocess

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, tool_infos, vet_calls, xhost
from scanengine import tools
from scanengine.grammar import GRAMMARS, Ctx, Refused
from scanengine.inventory import build
from scanengine.stages import discover


def read(run_dir, name):
    return json.loads((run_dir / name).read_text())


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    return Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]), run, tmp_path / "tpl")


# --- the grammar: one echo request, one in-scope address, nothing else -------------------------

ALLOWED = [
    ["-c", "1", "-W", "1", "-n", "192.0.2.5"],
    ["-c", "1", "-W", "2", "-n", "192.0.2.5"],
]


@pytest.mark.parametrize("args", ALLOWED)
def test_the_one_ping_form_is_accepted(args, ctx):
    final, targets = GRAMMARS["ping"].vet(args, ctx)
    assert targets == ["192.0.2.5"]
    assert final.count("-c") == 1 and final[final.index("-c") + 1] == "1"
    assert final.count("-W") == 1 and final[final.index("-W") + 1] in ("1", "2")
    assert final.count("-n") == 1                       # numeric output: it takes no value


REFUSED = [
    (["-c", "5", "-W", "1", "-n", "192.0.2.5"], "five echo requests, not one"),
    (["-c", "2", "-W", "1", "-n", "192.0.2.5"], "more than one echo request"),
    (["-c", "0", "-W", "1", "-n", "192.0.2.5"], "no echo request at all"),
    (["-c", "1", "-W", "3", "-n", "192.0.2.5"], "a wait of 1 s or 2 s only"),
    (["-c", "1", "-W", "0", "-n", "192.0.2.5"], "the same wait, out of range"),
    (["-c", "1", "-W", "-n", "192.0.2.5"], "a wait cannot be a flag"),
    (["-c", "1", "-W"], "a wait needs its value"),
    (["-c", "1", "-W", "1", "-n", "host0.example"], "a hostname: no name, no resolver"),
    (["-c", "1", "-W", "1", "-n", "198.51.100.5"], "out of scope"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.1"], "denied"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-v"], "one more flag"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-q"], "quiet changes what the log holds"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-4"], "no family switch"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-i", "0.2"], "no packet spacing"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-s", "56"], "no packet size"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-t", "5"], "no ttl of its own"),
    (["-c", "1", "-W", "1", "-n", "192.0.2.5", "-W", "2"], "a wait given twice"),
    (["-c", "1", "-W", "1", "-n"], "the address is positional, -n takes no value"),
]


@pytest.mark.parametrize("args,why", REFUSED)
def test_anything_else_about_the_ping_call_is_refused(args, why, ctx):
    with pytest.raises(Refused):
        GRAMMARS["ping"].vet(args, ctx)


def test_a_fragile_host_is_a_ping_target_like_any_other(tmp_path):
    """One echo request is exactly what a fragile host can take, so fragility is no reason to
    refuse the call — the stage decides which hosts to ask, the grammar only what may be asked."""
    ctx = Ctx(make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"]), tmp_path, tmp_path / "tpl")
    _, targets = GRAMMARS["ping"].vet(["-c", "1", "-W", "1", "-n", "192.0.2.40"], ctx)
    assert targets == ["192.0.2.40"]


def test_ping_is_registered_the_way_every_tool_is(tmp_path):
    """Binary, version probe, identity check, stage list, grammar: a box without ping must read as
    "that tool is not installed", the way every other stage's optional tool reads."""
    exe = tmp_path / "ping"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    assert tools.find("ping", search=str(tmp_path)) == str(exe)
    assert "ping" in tools.STAGE_TOOLS
    assert "ping" in tools.VERSION_ARGS and "ping" in tools.IDENTITY
    assert "ping" in GRAMMARS


# --- the TTL as a family, labelled a guess -----------------------------------------------------

@pytest.mark.parametrize("ttl,family", [(1, "unix-like"), (64, "unix-like"),
                                        (65, "windows"), (128, "windows"),
                                        (129, "network-device"), (255, "network-device"),
                                        (None, None)])
def test_a_ttl_maps_to_one_family_label_or_nothing(ttl, family):
    """64 hops left is the usual unix default, 128 the usual Windows one, anything above the two a
    router or a device: the reply's TTL, hops crossed unknown, so a family and not an OS."""
    assert discover.ttl_family(ttl) == family


# --- discover: one ping per live host, then the rows with the hint on them ---------------------

def ping_reply(ip, ttl):
    """One iputils reply. The leading number is the packet size, never the TTL: a host answering
    with 64 bytes and ttl=255 is still a network device."""
    return (f"PING {ip} ({ip}) 56(84) bytes of data.\n"
            f"64 bytes from {ip}: icmp_seq=1 ttl={ttl} time=0.842 ms\n"
            f"\n--- {ip} ping statistics ---\n"
            "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n")


def sweep_and_ping(tmp_path, up, replies):
    """Plays the nmap sweep (every address in `up` is up) and then one ping per live host: the log
    the call names gets `replies[ip]`, a host missing from `replies` answers nothing at all. The
    fake writes into the folder the stage made, so a stage that forgets `ping/` fails here the way
    the guard's own `open(log, "ab")` would."""
    def handler(tool, args, log):
        if tool == "nmap":
            (tmp_path / "discover.xml").write_text(nmap_xml(*[xhost(ip) for ip in up]))
            return 0
        body = replies.get(args[-1])
        if body is None:
            return 1                                    # iputils exits 1 on no reply
        (tmp_path / log).write_text(body)
        return 0
    return FakeGuard(tmp_path, handler=handler)


PING_TOOLS = tool_infos("nmap", "ping")


def test_discover_a_ttl_of_128_is_a_windows_guess_on_the_host_row(tmp_path):
    guard = sweep_and_ping(tmp_path, ["192.0.2.2"],
                           {"192.0.2.2": ping_reply("192.0.2.2", 128)})
    result = discover.run(make_ctx(tmp_path, guard, tools=PING_TOOLS))
    assert result.state == "done"
    assert [t for t, _ in guard.calls] == ["nmap", "ping"]
    assert guard.logs == ["discover.log", "ping/192.0.2.2.log"]
    _, args = guard.calls[1]
    assert args[:2] == ["-c", "1"] and args[-1] == "192.0.2.2"
    assert args[args.index("-W") + 1] in ("1", "2") and "-n" in args
    vet_calls(guard)                                    # the real grammar takes this argv
    row, = read(tmp_path, "hosts.json")
    assert row["ttl"] == 128 and row["os_family_guess"] == "windows"


def test_discover_pings_each_live_host_once_and_labels_each_reply(tmp_path):
    up = ["192.0.2.2", "192.0.2.3", "192.0.2.4"]
    guard = sweep_and_ping(tmp_path, up, {ip: ping_reply(ip, ttl) for ip, ttl in
                                         zip(up, (64, 255, 128))})
    result = discover.run(make_ctx(tmp_path, guard, tools=PING_TOOLS))
    assert result.state == "done" and result.counts["live"] == 3
    assert result.counts["ping"] == "used"              # the hint went out and came back
    # one call per live address, in address order, each log named after the address it answers
    assert [t for t, _ in guard.calls] == ["nmap", "ping", "ping", "ping"]
    assert guard.logs == ["discover.log", "ping/192.0.2.2.log", "ping/192.0.2.3.log",
                          "ping/192.0.2.4.log"]
    rows = read(tmp_path, "hosts.json")
    assert [r["os_family_guess"] for r in rows] == ["unix-like", "network-device", "windows"]
    assert [r["ttl"] for r in rows] == [64, 255, 128]
    assert [r["seen_by"] for r in rows] == ["tcp"] * 3   # the hint replaces no sighting


@pytest.mark.parametrize("body", [None, "", "connect: Network is unreachable\n",
                                  "64 bytes from 192.0.2.2: icmp_seq=1 ttl=x time=0.8 ms\n"])
def test_discover_a_reply_that_never_came_is_a_null_ttl_and_guess(tmp_path, body):
    guard = sweep_and_ping(tmp_path, ["192.0.2.2"], {} if body is None else
                           {"192.0.2.2": body})
    result = discover.run(make_ctx(tmp_path, guard, tools=PING_TOOLS))
    assert result.state == "done"                       # a hint nobody answered fails no stage
    row, = read(tmp_path, "hosts.json")
    assert row["ttl"] is None and row["os_family_guess"] is None


def test_discover_a_ping_that_hangs_is_a_null_ttl_and_leaves_the_sweep_standing(tmp_path):
    def handler(tool, args, log):
        if tool == "nmap":
            (tmp_path / "discover.xml").write_text(nmap_xml(xhost("192.0.2.2")))
            return 0
        raise subprocess.TimeoutExpired(tool, 0)        # the guard killed the group
    result = discover.run(make_ctx(tmp_path, FakeGuard(tmp_path, handler=handler),
                                   tools=PING_TOOLS))
    assert result.state == "done" and result.counts["live"] == 1
    row, = read(tmp_path, "hosts.json")
    assert row["ttl"] is None and row["os_family_guess"] is None


def test_discover_without_the_ping_binary_asks_for_nothing_says_nothing(tmp_path):
    guard = sweep_and_ping(tmp_path, ["192.0.2.2"], {"192.0.2.2": ping_reply("192.0.2.2", 128)})
    result = discover.run(make_ctx(tmp_path, guard, tools=tool_infos("nmap")))
    assert result.state == "done" and [t for t, _ in guard.calls] == ["nmap"]
    assert result.counts["ping"] == "missing"           # the count says which of the four it was
    row, = read(tmp_path, "hosts.json")
    # absent or null both read as "this run has no opinion on the family"
    assert row.get("os_family_guess") is None


# --- what the stage records about the probe itself, beside `arp_scan` ---------------------------

def test_discover_records_that_the_hint_was_used_when_any_reply_came(tmp_path):
    """One answer out of two hosts is the hint being used: the other host's silence is that host's
    own answer, and is no reason to say the probe went nowhere."""
    guard = sweep_and_ping(tmp_path, ["192.0.2.2", "192.0.2.3"],
                           {"192.0.2.2": ping_reply("192.0.2.2", 64)})
    result = discover.run(make_ctx(tmp_path, guard, tools=PING_TOOLS))
    assert result.state == "done" and result.counts["ping"] == "used"
    assert [r["os_family_guess"] for r in read(tmp_path, "hosts.json")] == ["unix-like", None]


def test_discover_records_no_reply_when_every_host_was_silent(tmp_path):
    """Every ping asked, nothing answered: the run page can then say the subnet did not answer,
    which is not the same fact as a box with no ping in it."""
    guard = sweep_and_ping(tmp_path, ["192.0.2.2", "192.0.2.3"], {})
    result = discover.run(make_ctx(tmp_path, guard, tools=PING_TOOLS))
    assert result.state == "done" and result.counts["live"] == 2
    assert result.counts["ping"] == "no reply"
    assert [r["ttl"] for r in read(tmp_path, "hosts.json")] == [None, None]


def test_discover_records_no_live_hosts_when_the_sweep_found_nobody(tmp_path):
    """Nobody answered the sweep, so nothing was asked and nothing was refused: a third answer,
    beside the binary and the silence."""
    guard = sweep_and_ping(tmp_path, [], {})
    result = discover.run(make_ctx(tmp_path, guard, tools=PING_TOOLS))
    assert result.state == "done" and result.counts["live"] == 0
    assert result.counts["ping"] == "no live hosts"
    assert [t for t, _ in guard.calls] == ["nmap"]          # nothing was pinged


def test_discover_records_a_rejected_ping_as_rejected(tmp_path):
    """A BusyBox `ping` whose banner names no iputils is found and rejected: `missing` would say the
    box has no ping at all, and the dashboard lists only a tool with no path (review #5)."""
    guard = sweep_and_ping(tmp_path, ["192.0.2.2"], {"192.0.2.2": ping_reply("192.0.2.2", 64)})
    result = discover.run(make_ctx(tmp_path, guard,
                                   tools=tool_infos("nmap", rejected=("ping",))))
    assert result.state == "done" and result.counts["live"] == 1
    assert result.counts["ping"] == "rejected"
    assert [t for t, _ in guard.calls] == ["nmap"]           # a rejected binary is asked for nothing


# --- the inventory carries the guess, and an older run folder still reads ----------------------

SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])


def host_row(ip, **extra):
    return {"ip": ip, "mac": "", "seen_by": "tcp"} | extra


def test_an_inventory_device_carries_the_ttl_guess(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(
        [host_row("192.0.2.10", ttl=128, os_family_guess="windows")]))
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["os_family_guess"] == "windows"
    assert dev["role"] is None               # a TTL guesses a family, it settles no role


def test_a_merged_device_keeps_the_guess_of_the_host_that_answered(tmp_path):
    mac = "00:09:0f:00:00:01"
    (tmp_path / "hosts.json").write_text(json.dumps([
        host_row("192.0.2.20", mac=mac, ttl=64, os_family_guess="unix-like"),
        {"ip": "192.0.2.21", "mac": mac, "seen_by": "arp"}]))
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["ips"] == ["192.0.2.20", "192.0.2.21"]
    assert dev["os_family_guess"] == "unix-like"


def test_an_old_hosts_json_without_the_ttl_keys_reads_unchanged(tmp_path):
    """A run folder saved before these keys existed builds the device it always built, with the new
    key saying nothing — no page has to know which runs predate the hint."""
    (tmp_path / "hosts.json").write_text(json.dumps(
        [{"ip": "192.0.2.10", "mac": "", "seen_by": "tcp"}]))
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["role"] is None and dev["vendor"] == "" and dev["os_family_guess"] is None


def test_the_ping_identity_probe_is_the_one_iputils_answers():
    """iputils' ping refuses `--version` (it prints usage, which names no suite): only `-V` prints
    "ping from iputils", so the probe must be -V or every real box rejects ping and no TTL is read."""
    argv, pattern = tools.IDENTITY["ping"]
    assert (argv or tools.VERSION_ARGS["ping"]) == ["-V"]
    assert re.search(pattern, "ping from iputils 20250605\nlibcap: yes, IDN: yes\n")


@pytest.mark.parametrize("error", [Refused("target '192.0.2.2' is not an in-scope literal IPv4"),
                                   OSError("No such file or directory: 'ping'")])
def test_discover_a_ping_the_guard_refuses_or_cannot_start_fails_no_stage(tmp_path, error):
    def handler(tool, args, log):
        if tool == "nmap":
            (tmp_path / "discover.xml").write_text(nmap_xml(xhost("192.0.2.2")))
            return 0
        raise error
    result = discover.run(make_ctx(tmp_path, FakeGuard(tmp_path, handler=handler),
                                   tools=PING_TOOLS))
    assert result.state == "done" and result.counts["live"] == 1
    row, = read(tmp_path, "hosts.json")
    assert row["ttl"] is None and row["os_family_guess"] is None


def test_discover_does_not_ping_an_address_only_a_name_put_in_scope(tmp_path):
    """A name run's resolved address that the site does not own (a CDN edge, most of the time) is
    on the live list on the resolver's word: a TTL from a third party's edge says nothing about the
    client's network and would label that edge a guessed family, so it is never pinged. The site's
    own hosts still are."""
    from scanengine.resolve import Target
    edge = "198.51.100.9"                               # RFC 5737, outside the site's 192.0.2.0/24
    guard = sweep_and_ping(tmp_path, ["192.0.2.2"],
                           {"192.0.2.2": ping_reply("192.0.2.2", 64), edge: ping_reply(edge, 57)})
    ctx = make_ctx(tmp_path, guard, tools=PING_TOOLS,
                   targets=(Target("app.example.com", (edge,), (), "2026-11-16T10:00:00+05:30"),),
                   names=(("app.example.com", (edge,)),))
    result = discover.run(ctx)
    assert result.state == "done"
    assert [a[-1] for t, a in guard.calls if t == "ping"] == ["192.0.2.2"]
    rows = {r["ip"]: r for r in read(tmp_path, "hosts.json")}
    assert rows[edge]["seen_by"] == "name"
    assert rows[edge].get("ttl") is None and rows[edge].get("os_family_guess") is None
    assert rows["192.0.2.2"]["os_family_guess"] == "unix-like"


def test_discover_says_a_names_only_run_asked_nobody_rather_than_no_reply(tmp_path):
    """Every live address came from a name the site does not own: nothing was pinged, which is not
    "the range drops ICMP" — the count says which it was."""
    from scanengine.resolve import Target
    edge = "198.51.100.9"
    guard = sweep_and_ping(tmp_path, [], {})
    ctx = make_ctx(tmp_path, guard, tools=PING_TOOLS, target_range="",
                   targets=(Target("app.example.com", (edge,), (), "2026-11-16T10:00:00+05:30"),),
                   names=(("app.example.com", (edge,)),))
    result = discover.run(ctx)
    assert [t for t, _ in guard.calls if t == "ping"] == []
    assert result.counts["ping"] == "names only"
