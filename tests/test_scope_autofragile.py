"""Z0 task Z1: the scope's auto-fragile set and the #10 contract fix.

The scanner judges some hosts fragile itself, after port listing (Z0.2, design
docs/plans/2026-11-20-z0-auto-fragile-signatures.md, "Build-ready revision" and RZ-1). Those hosts
must be refused deep probes exactly like the site's own `scope.fragile` hosts. #10's guard check
(`Guard._refuse_deep_on_fragile`) asks `is_fragile` for an address and `overlaps_fragile` for a
range, so both read one set, `fragile_nets()` = the site file ∪ the auto /32s, and the guard needs
no change. The auto set only grows: no copy of a scope (`narrowed`, `with_names`,
`with_auto_fragile`) can drop a host from it. A non-IPv4 entry is refused.
Synthetic RFC 5737 addresses only; no network: the one tool that runs here is echo."""
import dataclasses
import ipaddress

import pytest

from helpers import ECHO, make_scope
from scanengine.grammar import Ctx, Grammar, Refused
from scanengine.guard import AUTO_FRAGILE_REFUSAL, AUTO_MARK, Guard
from scanengine.intensity import TODAY
from scanengine.scope import NameMap, Scope

N = ipaddress.IPv4Network
GOOD = "192.0.2.5"
FRAG = "192.0.2.200"                 # on the site's fragile list
AUTO, AUTO2 = "192.0.2.50", "192.0.2.51"   # judged fragile by the scanner


def site(fragile=(f"{FRAG}/32",)):
    return make_scope(["192.0.2.0/24"], fragile=fragile)


# --- 1. one set: fragile_nets() = site file ∪ auto /32s -------------------------------------------

def test_a_site_scope_has_no_auto_set_and_its_fragile_nets_are_the_site_file():
    s = site()
    assert s.auto_fragile == frozenset()
    assert s.fragile_nets() == (N(f"{FRAG}/32"),)


def test_fragile_nets_is_the_site_file_then_each_auto_address_as_a_32():
    s = site().with_auto_fragile([AUTO2, AUTO])
    assert s.fragile_nets() == (N(f"{FRAG}/32"), N(f"{AUTO}/32"), N(f"{AUTO2}/32"))


def test_scope_fragile_stays_the_site_file():
    s = site().with_auto_fragile([AUTO])
    assert s.fragile == (N(f"{FRAG}/32"),)
    assert s.auto_fragile == frozenset({AUTO})


def test_is_fragile_reads_the_auto_set():
    s = site().with_auto_fragile([AUTO])
    assert s.is_fragile(AUTO) and s.is_fragile(FRAG)
    assert not s.is_fragile(GOOD) and not s.is_fragile(AUTO2)


@pytest.mark.parametrize("net,held", [
    ("192.0.2.0/24", True),          # holds the auto host
    ("192.0.2.48/28", True),
    (f"{AUTO}/32", True),
    ("192.0.2.0/28", False),         # .0-.15: neither the auto host nor the site's
])
def test_overlaps_fragile_reads_the_auto_set(net, held):
    s = make_scope(["192.0.2.0/24"]).with_auto_fragile([AUTO])     # no site fragile at all
    assert s.overlaps_fragile(N(net)) is held


def test_an_auto_address_is_fragile_with_no_site_fragile_file():
    s = make_scope(["192.0.2.0/24"]).with_auto_fragile([AUTO])
    assert s.is_fragile(AUTO)
    assert s.fragile == () and s.fragile_nets() == (N(f"{AUTO}/32"),)


# --- 2. the widened scope is a new frozen Scope, and the set only grows ---------------------------

def test_with_auto_fragile_returns_a_new_frozen_scope_and_leaves_the_old_one_alone():
    old = site()
    new = old.with_auto_fragile([AUTO])
    assert isinstance(new, Scope) and new is not old
    assert old.auto_fragile == frozenset() and not old.is_fragile(AUTO)
    with pytest.raises(dataclasses.FrozenInstanceError):
        new.auto_fragile = frozenset()                      # type: ignore[misc]
    assert hash(new) == hash(site().with_auto_fragile([AUTO]))


def test_with_auto_fragile_only_grows():
    s = site().with_auto_fragile([AUTO])
    assert s.with_auto_fragile([AUTO2]).auto_fragile == frozenset({AUTO, AUTO2})
    assert s.with_auto_fragile([]).auto_fragile == frozenset({AUTO})
    assert s.with_auto_fragile([AUTO]).auto_fragile == frozenset({AUTO})
    assert s.with_auto_fragile([AUTO2]).is_fragile(AUTO)


def test_with_auto_fragile_keeps_every_other_field():
    names = NameMap((("app.example.com", (GOOD,)),))
    s = make_scope(["192.0.2.0/24"], deny=["192.0.2.9/32"], fragile=[f"{FRAG}/32"]) \
        .narrowed(["192.0.2.0/25"]).with_names(names)
    w = s.with_auto_fragile([AUTO])
    assert (w.allow, w.deny, w.fragile, w.limit, w.name_addresses) == \
        (s.allow, s.deny, s.fragile, s.limit, s.name_addresses)


def test_narrowed_keeps_the_auto_set():
    s = site().with_auto_fragile([AUTO])
    n = s.narrowed(["192.0.2.0/25"])
    assert n.auto_fragile == frozenset({AUTO}) and n.is_fragile(AUTO)
    assert n.narrowed(["192.0.2.0/26"]).auto_fragile == frozenset({AUTO})
    assert s.narrowed([]).auto_fragile == frozenset({AUTO})        # names-only approval


def test_with_names_keeps_the_auto_set():
    s = site().with_auto_fragile([AUTO])
    n = s.with_names(NameMap((("app.example.com", (GOOD,)),)))
    assert n.auto_fragile == frozenset({AUTO}) and n.is_fragile(AUTO)


def test_the_auto_set_cannot_be_mutated_through_the_set_it_was_built_from():
    ips = [AUTO]
    s = site().with_auto_fragile(ips)
    ips.clear()
    assert s.is_fragile(AUTO)


# --- 3. non-IPv4 entries are refused --------------------------------------------------------------

BAD = ["192.0.2.010", "192.0.2.0/24", "192.0.2.50/32", "host.example.com", "", " 192.0.2.50",
       "192.0.2.256", "3232236037", "0xc0000232", "2001:db8::1", "192.0.2"]


@pytest.mark.parametrize("bad", BAD)
def test_with_auto_fragile_refuses_a_non_ipv4_entry(bad):
    with pytest.raises(ValueError, match="auto_fragile"):
        site().with_auto_fragile([AUTO, bad])


@pytest.mark.parametrize("bad", [None, 3232236037, ipaddress.IPv4Address(AUTO), b"192.0.2.50"])
def test_with_auto_fragile_refuses_an_entry_that_is_not_a_string(bad):
    with pytest.raises(ValueError, match="auto_fragile"):
        site().with_auto_fragile([bad])


@pytest.mark.parametrize("one", [AUTO, AUTO.encode()])
def test_with_auto_fragile_refuses_one_string_for_a_list(one):
    with pytest.raises(ValueError, match="auto_fragile takes a list of addresses, not one string"):
        site().with_auto_fragile(one)                       # type: ignore[arg-type]


@pytest.mark.parametrize("bad", BAD)
def test_the_constructor_refuses_a_non_ipv4_entry(bad):
    s = site()
    with pytest.raises(ValueError, match="auto_fragile"):
        Scope(s.allow, s.deny, s.fragile, auto_fragile=frozenset({bad}))
    with pytest.raises(ValueError, match="auto_fragile"):
        dataclasses.replace(s, auto_fragile=frozenset({AUTO, bad}))


@pytest.mark.parametrize("container", [set, list, tuple])
def test_the_constructor_refuses_a_set_that_is_not_frozen(container):
    s = site()
    with pytest.raises(TypeError, match="auto_fragile"):
        Scope(s.allow, s.deny, s.fragile, auto_fragile=container([AUTO]))


# --- 4. #10's guard check refuses an auto host (Z1: no change to its test; Z5: the refusal names
# the host as auto-fragile, Z1 review minor 4) ---------------------------------------------------

ANY = {"anything": Grammar(positional=lambda value, ctx: value)}     # a grammar that checks nothing


def ctx_for(tmp_path, scope):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    return Ctx(scope, run, tmp_path / "tpl", names=scope.name_addresses)


def nmap_guard(ctx, tmp_path):
    return Guard(ctx, tmp_path / "audit.jsonl", {"nmap": ECHO}, intensity=TODAY)


def version_scan(ctx, target):
    return ["-sV", "-Pn", "-n", "-p", "22", "-oX", str(ctx.run_dir / "v.xml"), target]


def test_a_real_guard_refuses_a_deep_call_to_a_32_auto_address(tmp_path):
    ctx = ctx_for(tmp_path, make_scope(["192.0.2.0/24"]).with_auto_fragile([AUTO]))
    g = nmap_guard(ctx, tmp_path)
    with pytest.raises(Refused) as exc:
        g.call("nmap", version_scan(ctx, AUTO), "v.log")
    assert str(exc.value) == AUTO_FRAGILE_REFUSAL + AUTO + AUTO_MARK
    assert g.call("nmap", version_scan(ctx, GOOD), "v.log") == 0     # a plain host still passes


def test_the_same_deep_call_passes_before_the_scope_is_widened(tmp_path):
    ctx = ctx_for(tmp_path, make_scope(["192.0.2.0/24"]))
    assert nmap_guard(ctx, tmp_path).call("nmap", version_scan(ctx, AUTO), "v.log") == 0


def test_a_real_guard_still_lets_port_listing_reach_an_auto_address(tmp_path):
    ctx = ctx_for(tmp_path, make_scope(["192.0.2.0/24"]).with_auto_fragile([AUTO]))
    args = ["-sT", "-Pn", "-n", "-p", "22", "-oX", str(ctx.run_dir / "p.xml"), AUTO]
    assert nmap_guard(ctx, tmp_path).call("nmap", args, "p.log") == 0


@pytest.mark.parametrize("target,refused", [
    ("192.0.2.0/24", True),          # holds the auto host
    ("192.0.2.48/28", True),
    ("192.0.2.0/28", False),         # holds no fragile address
])
def test_a_real_guard_refuses_a_deep_range_call_that_holds_an_auto_address(tmp_path, target,
                                                                           refused):
    ctx = ctx_for(tmp_path, make_scope(["192.0.2.0/24"]).with_auto_fragile([AUTO]))
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, ANY, intensity=TODAY)
    if refused:
        with pytest.raises(Refused) as exc:
            g.call("anything", [target], "a.log")
        assert str(exc.value) == AUTO_FRAGILE_REFUSAL + target + AUTO_MARK
    else:
        assert g.call("anything", [target], "a.log") == 0


def test_a_real_guard_refuses_an_auto_address_kept_through_narrowed_and_with_names(tmp_path):
    names = NameMap((("app.example.com", (GOOD,)),))
    scope = make_scope(["192.0.2.0/24"]).with_auto_fragile([AUTO]) \
        .narrowed(["192.0.2.0/25"]).with_names(names)
    ctx = ctx_for(tmp_path, scope)
    with pytest.raises(Refused) as exc:
        nmap_guard(ctx, tmp_path).call("nmap", version_scan(ctx, AUTO), "v.log")
    assert str(exc.value) == AUTO_FRAGILE_REFUSAL + AUTO + AUTO_MARK


def test_a_name_pinned_to_an_auto_address_is_refused(tmp_path):
    names = NameMap((("app.example.com", (GOOD, AUTO)),))
    ctx = ctx_for(tmp_path, make_scope(["192.0.2.0/24"]).with_names(names)
                  .with_auto_fragile([AUTO]))
    g = Guard(ctx, tmp_path / "audit.jsonl", {"httpx": ECHO}, intensity=TODAY)
    args = ["-u", f"https://{AUTO}:443", "-H", "Host: app.example.com",
            "-o", str(ctx.run_dir / "h.json")]
    with pytest.raises(Refused, match="fragile"):
        g.call("httpx", args, "h.log")


# --- Z1 review minor 1: is_fragile's O(1) auto test answers exactly as fragile_nets() does -------
def test_is_fragile_agrees_with_fragile_nets_on_every_address_of_a_24():
    base = make_scope(["192.0.2.0/24"], fragile=["192.0.2.128/27"])
    scope = base.with_auto_fragile(["192.0.2.5", "192.0.2.200", "192.0.2.130"])
    for n in range(256):
        ip = f"192.0.2.{n}"
        addr = ipaddress.IPv4Address(ip)
        assert scope.is_fragile(ip) == any(addr in net for net in scope.fragile_nets()), ip


def test_is_fragile_stays_cheap_with_a_large_auto_set(monkeypatch):
    """NEXT 326: the guard is the work, not a clock. Each call may test the address against the site's own fragile networks
    (none here) and no more: an is_fragile that walked the 508 auto /32s as networks (~0.17 s for these 2,032 calls) passed
    the old 2.0 s cap; it now fails the count. The loose thread-CPU cap stays as a backstop for any other slow step."""
    import time
    # documentation ranges only (AGENT-BRIEF)
    hosts = [f"{net}.{i}" for net in ("192.0.2", "198.51.100") for i in range(1, 255)]
    scope = make_scope(["192.0.2.0/24", "198.51.100.0/24"]).with_auto_fragile(hosts)
    checks, real = [0], ipaddress.IPv4Network.__contains__
    monkeypatch.setattr(ipaddress.IPv4Network, "__contains__", lambda net, a: checks.__setitem__(0, checks[0] + 1) or real(net, a))
    start = time.thread_time()                      # thread CPU, not the wall clock
    for _ in range(4):
        for ip in hosts:
            assert scope.is_fragile(ip)
    assert time.thread_time() - start < 2.0        # ~2,000 calls: O(1) each, ~0.01 s measured
    assert checks[0] <= 4 * len(hosts) * len(scope.fragile), checks[0]    # no network test per auto-fragile host
