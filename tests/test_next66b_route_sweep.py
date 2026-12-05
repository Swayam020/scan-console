"""NEXT 66b (S1 tail; C6: the free run's route gate), fix round r1 (safety review of 4625eee0). The
gate asked `ip -4 route get` only for the FIRST and LAST usable address of scope.allow, so a
more-specific route over a middle slice (another interface, another gateway on the same interface, or
a blackhole/prohibit route) passed: the run claimed the whole range while part of it left by a path
the acknowledgement never bound, and the guard never reads routes.

Every address this run can target is asked now (ascending): this machine's own addresses and the scan
LINK's own network and broadcast addresses are skipped, and when scope.allow is narrower than the
link, its own two edge addresses ARE hosts on the link and are asked too (r1 must-fix 1: a /32 or /31
--range or a resolved name can target them). The first offending address stops the sweep and names
itself with its dev and via in the NARROW sentence, and a range above authority.MAX_ROUTE_ASKS
addresses is refused without asking any address (never a sample). The sweep has ONE budget,
ROUTE_SWEEP_DEADLINE_S (r2: the r1 per-ask 2 s bound measured how fast a loaded host starts `ip`,
not the route, and refused a good run): each ask gets the time left in it, with none left the run
is refused before asking, and a hung ask refuses the run with its own line, never a pass. The
measured cost is in authority._leaks' docstring.

RFC 5737 addresses and RFC 7042 MACs only; every `ip -4 route get` answer is a function here except
the timeout cases' stand-in `ip` (a local script, no network), and no packet, route or interface is
touched. The cli and quickstart cases inject the host reads the same way test_run_free_mode /
test_quickstart do."""
import ipaddress
import json
import subprocess

import pytest

from scanengine import authority, cli, hostnet, scopeprop
from test_authorisation import texts
from test_cli import stub_pipeline
from test_quickstart import fresh, run_folders, token_of  # noqa: F401  (fresh is a fixture)
from test_run_free_mode import A, acked, free_args, no_run, on_host, tmp_path_of  # noqa: F401  (fixtures)

MAC = "00:00:5e:00:53:01"
ADDR = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
        "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
        "3: eth1    inet 198.51.100.20/24 brd 198.51.100.255 scope global eth1\\       valid_lft forever preferred_lft forever\n")
NEIGH = f"192.0.2.1 dev eth0 lladdr {MAC} REACHABLE\n"
SLICE = ipaddress.IPv4Network("192.0.2.64/26")      # neither end of the /24: the trace's middle slice
ALLOWED = ipaddress.IPv4Network("192.0.2.0/24")


def network():
    """The 192.0.2.0/24 this machine is on through eth0, as the gate's proposal names it (eth1's
    198.51.100.0/24 is proposed beside it and is not the judged one)."""
    proposal = scopeprop.propose(
        ADDR, "203.0.113.1 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0\n    cache\n", NEIGH)
    return [n for n in proposal.networks if n.cidr == "192.0.2.0/24"][0]


def on_link(ip):
    return f"{ip} dev eth0 src 192.0.2.10 uid 0 \n    cache \n"


def in_slice(ip):
    return ipaddress.IPv4Address(ip) in SLICE


def kernel(divert=None):
    """A kernel and the addresses it was asked: `divert(ip)` answers an address this kernel routes
    differently, every other address is on eth0's own link."""
    asked = []

    def ask(ip):
        asked.append(ip)
        return divert(ip) if divert is not None else on_link(ip)
    return ask, asked


def sweep_of_24():
    """Every usable address of the /24 except this machine's own .10, ascending."""
    return [f"192.0.2.{i}" for i in range(1, 255) if i != 10]


# -- the trace's repro: a middle slice that leaves by another path -----------------------------------

def test_a_middle_slice_routed_out_of_another_interface_is_refused():
    ask, asked = kernel(lambda ip: (f"{ip} via 198.51.100.1 dev eth1 src 198.51.100.20 uid 0 \n    cache \n"
                                    if in_slice(ip) else on_link(ip)))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"part of {ALLOWED} is routed through the gateway 198.51.100.1 on eth1, not on "
                   f"eth0's own link: {authority.NARROW}; first offending address: 192.0.2.64"]
    assert asked[-1] == "192.0.2.64" and "192.0.2.65" not in asked   # the first offender stops it


def test_a_middle_slice_routed_through_another_gateway_on_the_same_interface_is_refused():
    ask, asked = kernel(lambda ip: (f"{ip} via 192.0.2.200 dev eth0 src 192.0.2.10 uid 0 \n"
                                    if in_slice(ip) else on_link(ip)))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"part of {ALLOWED} is routed through the gateway 192.0.2.200 on eth0, not on "
                   f"eth0's own link: {authority.NARROW}; first offending address: 192.0.2.64"]
    assert asked[-1] == "192.0.2.64"


@pytest.mark.parametrize("kind,answer", [
    ("blackhole", "blackhole {ip} dev eth0 table main src 192.0.2.10 uid 0 \n"),
    ("blackhole", "blackhole {ip}\n"),                 # a typed answer that prints no dev is still typed
    ("prohibit", "prohibit {ip} dev eth0 src 192.0.2.10 uid 0 \n"),
])
def test_a_typed_route_over_a_middle_slice_is_refused(kind, answer):
    ask, asked = kernel(lambda ip: answer.format(ip=ip) if in_slice(ip) else on_link(ip))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"192.0.2.64 in {ALLOWED} is answered as {kind}, not as one host on eth0: "
                   f"{authority.NARROW}"]              # a range wider than /31: narrow, never "take it out"
    assert asked[-1] == "192.0.2.64"


def test_a_more_specific_route_on_the_same_link_passes():
    ask, asked = kernel(lambda ip: f"{ip} dev eth0 src 192.0.2.10 uid 0 \n" if in_slice(ip) else on_link(ip))
    assert authority._leaks(ALLOWED, network(), ADDR, ask) == []
    assert asked == sweep_of_24()


def test_an_unreadable_answer_over_a_middle_slice_refuses():
    ask, asked = kernel(lambda ip: "" if in_slice(ip) else on_link(ip))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"the kernel gave no route for 192.0.2.64 in {ALLOWED}: {authority.NARROW}"]
    assert asked[-1] == "192.0.2.64"


def test_the_sweep_never_asks_this_machines_own_addresses():
    ask, asked = kernel()
    assert authority._leaks(ALLOWED, network(), ADDR, ask) == []
    assert "192.0.2.10" not in asked and "127.0.0.1" not in asked and "198.51.100.20" not in asked
    assert asked == sweep_of_24()


# -- r1 must-fix 1: a narrowed allow's own edges are hosts the run can target ------------------------


def edge_route(edge):
    """The kernel's answers when one host route on `edge` (an ordinary host on the /24 link: the
    narrowed allow's own network or broadcast address) sends it out through eth1."""
    def ask(ip):
        return (f"{ip} via 198.51.100.1 dev eth1 src 198.51.100.20 uid 0 \n    cache \n"
                if ip == edge else on_link(ip))
    return ask


def test_the_free_run_refuses_the_allows_network_address_routed_away(acked, monkeypatch, capsys):
    """r1 must-fix 1: a /32 at the narrowed allow's own network address. It is an ordinary host on
    the /24 link, so the run can target it (`--range .64/32`); the sweep used to skip it as an edge
    and the run went ahead, 62 asks and .64 never asked."""
    (acked.dir / "scope.allow").write_text("192.0.2.64/26\n")
    on_host(monkeypatch, texts(**A), route=edge_route("192.0.2.64"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.64/32")) == 2
    err = capsys.readouterr().err
    assert (f"part of {SLICE} is routed through the gateway 198.51.100.1 on eth1, not on eth0's own "
            f"link: {authority.NARROW}; first offending address: 192.0.2.64") in err
    assert seen == {} and no_run(tmp_path_of(acked))


def test_the_free_run_refuses_the_allows_broadcast_address_routed_away(acked, monkeypatch, capsys):
    """r1 must-fix 1: a /31 holding the narrowed allow's own broadcast address. .127 is an ordinary
    host on the /24 (the link's broadcast is .255), so the run can target it (`--range .126/31`);
    the sweep used to skip it as an edge."""
    (acked.dir / "scope.allow").write_text("192.0.2.64/26\n")
    on_host(monkeypatch, texts(**A), route=edge_route("192.0.2.127"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.126/31")) == 2
    err = capsys.readouterr().err
    assert (f"part of {SLICE} is routed through the gateway 198.51.100.1 on eth1, not on eth0's own "
            f"link: {authority.NARROW}; first offending address: 192.0.2.127") in err
    assert seen == {} and no_run(tmp_path_of(acked))


# -- r1 nit 4: the three unreadable middle-slice answers the shared logic refuses --------------------


def test_a_middle_slice_on_another_dev_only_interface_is_refused():
    ask, asked = kernel(lambda ip: (f"{ip} dev tun0 src 198.51.100.20 uid 0 \n    cache \n"
                                    if in_slice(ip) else on_link(ip)))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"part of {ALLOWED} is routed through tun0, not eth0: {authority.NARROW}; "
                   f"first offending address: 192.0.2.64"]
    assert asked[-1] == "192.0.2.64" and "192.0.2.65" not in asked


def test_a_middle_slice_whose_gateway_the_reader_cannot_place_is_refused():
    ask, asked = kernel(lambda ip: (f"{ip} dev eth0 zzz via 198.51.100.1 src 192.0.2.10 uid 0 \n"
                                    if in_slice(ip) else on_link(ip)))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"part of {ALLOWED} is routed through a gateway this check could not read on "
                   f"eth0, not on eth0's own link: {authority.NARROW}; first offending address: "
                   f"192.0.2.64"]
    assert asked[-1] == "192.0.2.64"


def test_a_middle_slice_with_no_readable_interface_is_refused():
    ask, asked = kernel(lambda ip: (f"{ip} frobnicate dev eth1\n" if in_slice(ip) else on_link(ip)))
    why = authority._leaks(ALLOWED, network(), ADDR, ask)
    assert why == [f"the kernel gave no route for 192.0.2.64 in {ALLOWED}: {authority.NARROW}"]
    assert asked[-1] == "192.0.2.64"


# -- the cap: a direct caller's wider range refuses, it never samples ---------------------------------

def test_the_widest_range_a_proposal_can_carry_stays_within_the_cap():
    """propose narrows anything wider than a /22 (scopeprop.MAX_PROPOSED_PREFIX), so a real free
    run's widest range has 1024 addresses, at most the cap (r1: every address of allowed may be
    asked, so the count is the range's whole size): the refusal is a guard for a direct caller,
    not a path a free run takes."""
    widest = 2 ** (32 - scopeprop.MAX_PROPOSED_PREFIX)
    assert scopeprop.MAX_PROPOSED_PREFIX == 22 and widest == 1024
    assert widest <= authority.MAX_ROUTE_ASKS == 1024


def test_a_range_above_the_cap_is_refused_without_asking_any_address(monkeypatch):
    monkeypatch.setattr(authority, "MAX_ROUTE_ASKS", 60)
    asked = []
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/26"), network(), ADDR,
                           lambda ip: asked.append(ip) or on_link(ip))
    assert why == [f"192.0.2.0/26 has 64 addresses, more than the 60 this check asks: "
                   f"{authority.NARROW}"]
    assert asked == []


# -- r1 minor 2 / r2: a hung `ip` cannot stall the gate; a slow start is not a refusal ---------------

REAL_ROUTE_GET = authority.route_get          # taken once at import: monkeypatch replaces the name


def stand_in_ip(tmp_path, delay=0, stall=None):
    """A local stand-in for `ip` (a shell script, run as a real child): answers every
    `ip -4 route get` after `delay` seconds (only when the address asked is `stall`, if given), as
    on eth0's own link. No network, no route change."""
    wait = (f"sleep {delay}\n" if stall is None
            else f'[ "$4" = {stall} ] && sleep {delay}\n')
    path = tmp_path / "ip"
    path.write_text(f"#!/bin/sh\n{wait}"
                    "printf '%s dev eth0 src 192.0.2.10 uid 0 \\n    cache \\n' \"$4\"\n")
    path.chmod(0o755)
    return path


def run_of(script):
    """A `run=` for route_get: the real subprocess.run of the stand-in, every keyword passed on."""
    def run(argv, **kw):
        assert hostnet._allowed(argv), argv
        return subprocess.run([str(script), *argv[1:]], **kw)
    return run


def test_a_hung_ip_refuses_the_free_run_with_the_timeout_line(acked, monkeypatch, capsys):
    """r1 minor 2 / r2: a hung `ip -4 route get` is refused at the address it hung on, named, before
    any run folder: never a pass and never a stall. The one sweep budget is patched to 0.5 s and the
    stand-in sleeps 2.5 s, so the test is bounded by the boundary under test, not by a real wait. The
    allow is a /30 so the sweep is three asks, not a whole /24 of sleeps."""
    monkeypatch.setattr(authority, "ROUTE_SWEEP_DEADLINE_S", 0.5, raising=False)
    (acked.dir / "scope.allow").write_text("192.0.2.0/30\n")
    script = stand_in_ip(tmp_path_of(acked), delay=2.5)
    monkeypatch.setattr(authority, "route_get",
                        lambda ip, *a, **k: REAL_ROUTE_GET(ip, *a, run=run_of(script)))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert (f"route check timed out at 192.0.2.1: {authority.NARROW}"
            in capsys.readouterr().err)
    assert seen == {} and no_run(tmp_path_of(acked))


def test_a_slow_process_start_on_one_address_does_not_refuse_the_run(acked, monkeypatch, capsys):
    """66B-R2, the flake the full suite found on d90640cc: the r1 per-ask 2 s bound measured how
    fast a loaded host starts the `ip` process, not the route, and refused a good run at
    192.0.2.192 under load ~56. The sweep's one 60 s budget bounds the asks, so one 2.5 s start in an
    otherwise good sweep completes and the run goes ahead (the flake: only one address stalls)."""
    (acked.dir / "scope.allow").write_text("192.0.2.0/30\n")
    script = stand_in_ip(tmp_path_of(acked), delay=2.5, stall="192.0.2.2")
    monkeypatch.setattr(authority, "route_get",
                        lambda ip, *a, **k: REAL_ROUTE_GET(ip, *a, run=run_of(script)))
    monkeypatch.setattr(cli, "scanner_route_for", lambda *a, **k: ("192.0.2.10", "eth0"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0 and seen
    assert "timed out" not in capsys.readouterr().err


def test_a_sweep_past_its_deadline_refuses_before_any_address(monkeypatch):
    """r1 minor 2: the whole sweep has a deadline; past it the run is refused with its own line,
    never a pass. The deadline is patched to 0, so no wait is real."""
    monkeypatch.setattr(authority, "ROUTE_SWEEP_DEADLINE_S", 0, raising=False)
    asked = []
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/30"), network(), ADDR,
                           lambda ip: asked.append(ip) or on_link(ip))
    assert why == [f"route check took longer than 0 s: {authority.NARROW}"]
    assert asked == []


# -- the gate end to end: the free run and quickstart refuse before any run folder -------------------

def middle_slice(ip):
    return (f"{ip} via 198.51.100.1 dev eth1 src 198.51.100.20 uid 0 \n    cache \n"
            if in_slice(ip) else on_link(ip))


def test_the_free_run_refuses_a_middle_slice_and_starts_nothing(acked, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A), route=middle_slice)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert (f"part of {ALLOWED} is routed through the gateway 198.51.100.1 on eth1, not on eth0's "
            f"own link: {authority.NARROW}; first offending address: 192.0.2.64") in err
    assert seen == {} and no_run(tmp_path_of(acked))


def test_quickstart_refuses_a_middle_slice_and_writes_no_run_folder(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A), route=middle_slice)
    seen = stub_pipeline(monkeypatch)                       # if the gate let it through, no tool would run
    assert cli.main(["quickstart"]) == 2                    # the screen: nothing scanned yet
    token = token_of(capsys.readouterr().out)
    assert cli.main(["quickstart", "--i-am-authorised", token]) == 2
    err = capsys.readouterr().err
    assert "first offending address: 192.0.2.64" in err
    assert seen == {} and run_folders(fresh) == []


def test_quickstart_json_gives_the_middle_slice_refusal_in_the_object(fresh, monkeypatch, capsys):
    """r1 nit 5: the design's quickstart row is text and the --json object: the same gate refuses
    both, the object carries the reason, and nothing is scanned or written to a run folder."""
    on_host(monkeypatch, texts(**A), route=middle_slice)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["quickstart", "--json"]) == 2
    first = json.loads(capsys.readouterr().out)             # the screen: nothing scanned yet
    assert first["status"] == "ask" and first["screen"]["token"]
    assert cli.main(["quickstart", "--json", "--i-am-authorised", first["screen"]["token"]]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "refused"
    assert any("first offending address: 192.0.2.64" in r for r in doc["refusals"])
    assert seen == {} and run_folders(fresh) == []
