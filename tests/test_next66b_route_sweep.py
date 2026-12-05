"""NEXT 66b (S1 tail; C6: the free run's route gate). The gate asked `ip -4 route get` only for the
FIRST and LAST usable address of scope.allow, so a more-specific route over a middle slice (another
interface, another gateway on the same interface, or a blackhole/prohibit route) passed: the run
claimed the whole range while part of it left by a path the acknowledgement never bound, and the
guard never reads routes.

Every usable address is asked now (ascending; this machine's own skipped, as the old two ends were),
the first offending address stops the sweep and names itself with its dev and via in the NARROW
sentence, and a range wider than the /22 a proposal can carry (> authority.MAX_ROUTE_ASKS usable
addresses) is refused without asking any address (never a sample). The measured cost is in
authority._leaks' docstring.

RFC 5737 addresses and RFC 7042 MACs only; every `ip -4 route get` answer is a function here, no
`ip` runs, no packet, no route change. The cli and quickstart cases inject the host reads the same
way test_run_free_mode / test_quickstart do."""
import ipaddress

import pytest

from scanengine import authority, cli, scopeprop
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


# -- the cap: a direct caller's wider range refuses, it never samples ---------------------------------

def test_the_widest_range_a_proposal_can_carry_stays_under_the_cap():
    """propose narrows anything wider than a /22 (scopeprop.MAX_PROPOSED_PREFIX), so a real free
    run's widest range has 1022 usable addresses, under the cap: the refusal is a guard for a
    direct caller, not a path a free run takes."""
    widest = 2 ** (32 - scopeprop.MAX_PROPOSED_PREFIX) - 2
    assert scopeprop.MAX_PROPOSED_PREFIX == 22 and widest == 1022
    assert widest <= authority.MAX_ROUTE_ASKS == 1024


def test_a_range_above_the_cap_is_refused_without_asking_any_address(monkeypatch):
    monkeypatch.setattr(authority, "MAX_ROUTE_ASKS", 60)
    asked = []
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/26"), network(), ADDR,
                           lambda ip: asked.append(ip) or on_link(ip))
    assert why == [f"192.0.2.0/26 has 62 usable addresses, more than the 60 this check asks: "
                   f"{authority.NARROW}"]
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
