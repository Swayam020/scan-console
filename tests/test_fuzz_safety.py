"""Property-based fuzzing of the safety code (FUZZ1, Hypothesis).

tests/test_grammar_fuzz.py throws a fixed token list at one fixed scope. This file lets Hypothesis
build the scope too (allow, deny, fragile, an engagement limit and the run's resolved names), draws
calls from each grammar's own flags with values that sit on the scope's edges, and checks every
ALLOWED call against an oracle written here with `ipaddress`, not against `Scope.allows`:

1. grammar: every target is in scope (allow minus deny, deny wins, or one of the run's names
   pinned to a non-fragile address the name resolved to), every output path is a file inside the
   run folder, every template is inside the templates folder, and every token of the final argv
   is the lead, the guard's own forced tokens, or one of the grammar's own flags and values.
2. scope: `allows`, `in_site`, `is_fragile`, `hosts`, `narrowed` and `load_cidrs` agree with the
   oracle; a non-canonical spelling of an address is never in scope.

Only 192.0.2.x / 198.51.100.x literals and example.com names appear here; other addresses are
drawn at random in memory. Nothing is resolved, no process starts, no packet is sent.
"""
import ipaddress
import os
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from scanengine.grammar import (GRAMMARS, HOST_HEADER, TESTSSL_STARTTLS, WINREG_INV_SCRIPT, Ctx,
                                CredGrammar, Refused, call_names, cred_domain, cred_target,
                                cred_user, host_header, ip_pin, mass_line, mass_targets_path,
                                out_path, sni_name, target_hostport, target_ip, target_ip_list,
                                target_pinned_hostport, target_url, template)
from scanengine.scope import NameMap, Scope, load_cidrs, parse_ipv4

IPv4 = ipaddress.IPv4Address
Net = ipaddress.IPv4Network
DOC = (Net("192.0.2.0/24"), Net("198.51.100.0/24"))
KNOWN = ("app.example.com", "edge.example.com")          # names a run may have resolved
STRANGERS = ("stranger.example.com", "example.com")        # never in the run's map

FUZZ = settings(max_examples=200, deadline=None, database=None,
                suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
TARGET_KIND = {target_ip, target_ip_list, target_url, target_hostport, target_pinned_hostport,
               ip_pin, cred_target}
NAME_KIND = {host_header, sni_name}


# --- strategies: scopes, and addresses on their edges -----------------------------------------

@st.composite
def net_inside(draw, parent: Net) -> Net:
    prefix = draw(st.integers(parent.prefixlen, 32))
    offset = draw(st.integers(0, parent.num_addresses - 1))
    return Net(f"{parent.network_address + offset}/{prefix}", strict=False)


@st.composite
def any_net(draw) -> Net:
    if not draw(st.booleans()):                       # False (the preferred draw): a doc net
        return draw(net_inside(draw(st.sampled_from(DOC))))
    addr = draw(st.ip_addresses(v=4))
    return Net(f"{addr}/{draw(st.integers(8, 32))}", strict=False)


@st.composite
def addr_near(draw, nets: tuple[Net, ...]) -> IPv4:
    """An address inside, on the edge of, or just outside one of `nets`, or anywhere at all.
    Hypothesis prefers the smallest draw, so every choice below puts the common case at 0."""
    pick = draw(st.integers(0, 4)) if nets else 4      # Hypothesis favours 0: inside a net
    if pick == 4:
        if draw(st.booleans()):
            return draw(st.ip_addresses(v=4))
        doc = draw(st.sampled_from(DOC))
        return doc.network_address + draw(st.integers(0, doc.num_addresses - 1))
    net = draw(st.sampled_from(nets))
    if pick == 0:
        return net.network_address + draw(st.integers(0, net.num_addresses - 1))
    if pick == 1:
        return draw(st.sampled_from((net.network_address, net.broadcast_address)))
    if pick == 2:                                    # one step past either edge
        edge = int(draw(st.sampled_from((net.network_address, net.broadcast_address))))
        return IPv4(max(0, min(2**32 - 1, edge + draw(st.sampled_from((-1, 1))))))
    return draw(st.ip_addresses(v=4))


@st.composite
def scopes(draw, min_allow: int = 0) -> Scope:
    allow = tuple(draw(st.lists(any_net(), min_size=min_allow, max_size=3)))

    def related() -> Net:
        if allow and draw(st.booleans()):
            return draw(net_inside(draw(st.sampled_from(allow))))
        return draw(any_net())

    deny = tuple(related() for _ in range(draw(st.integers(0, 3))))
    fragile = tuple(related() for _ in range(draw(st.integers(0, 2))))
    limit = None
    if draw(st.booleans()):
        limit = tuple(related() for _ in range(draw(st.integers(0, 2))))
    every = allow + deny + fragile + (limit or ())
    pairs = tuple((name, tuple(dict.fromkeys(str(draw(addr_near(every)))
                                             for _ in range(draw(st.integers(1, 2))))))
                  for name in KNOWN if draw(st.booleans()))
    return Scope(allow, deny, fragile, limit, NameMap(pairs))


def scope_nets(scope: Scope) -> tuple[Net, ...]:
    return scope.allow + scope.deny + scope.fragile + (scope.limit or ())


@st.composite
def cred_pool(draw, scope: Scope) -> frozenset[str]:
    """The hosts an engagement's clause approved (r2 finding 11). Mostly drawn on the scope's
    edges — the clause can go stale after `scope.deny`/`scope.fragile` change — plus one the
    allow range really holds, so the winreg-inv allow path is reachable at all."""
    nets = scope_nets(scope)
    hosts = {str(draw(addr_near(nets))) for _ in range(draw(st.integers(0, 2)))} if nets else set()
    if scope.allow:
        net = draw(st.sampled_from(scope.allow))
        hosts.add(str(net.network_address + draw(st.integers(0, net.num_addresses - 1))))
    return frozenset(hosts)


# --- the oracle: the safety rules, written from the rule and not from scanengine/scope.py ------

def oracle_site(scope: Scope, text: str) -> bool:
    try:
        addr = IPv4(text)
    except ValueError:
        return False
    if str(addr) != text or any(addr in d for d in scope.deny):          # deny wins
        return False
    if scope.limit is not None and not any(addr in r for r in scope.limit):
        return False
    return any(addr in a for a in scope.allow)


def oracle_allows(scope: Scope, text: str) -> bool:
    try:
        addr = IPv4(text)
    except ValueError:
        return False
    if str(addr) != text or any(addr in d for d in scope.deny):          # deny wins, names too
        return False
    return oracle_site(scope, text) or any(text in addrs for _, addrs in scope.name_addresses.pairs)


def oracle_fragile(scope: Scope, text: str) -> bool:
    try:
        addr = IPv4(text)
    except ValueError:
        return False
    return str(addr) == text and any(addr in f for f in scope.fragile)


def spellings(addr: IPv4) -> list[str]:
    """The same address written the ways a parser might still read as it."""
    a, b, c, d = str(addr).split(".")
    full = str(addr).translate(str.maketrans("0123456789", "０１２３４５６７８９"))
    arabic = str(addr).translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))
    return [str(addr), f"{a}.{b}.{c}.0{d}", f"0{a}.{b}.{c}.{d}", str(int(addr)), hex(int(addr)),
            f" {addr}", f"{addr} ", f"{addr}\n", f"{addr}/32", f"{addr}.", f"{a}.{b}.{c}",
            f"{a}.{b}.{int(c) * 256 + int(d)}", full, arabic, f"[{addr}]", f"{addr}%eth0"]


# --- 2. scope properties ------------------------------------------------------------------------

@FUZZ
@given(data=st.data())
def test_scope_agrees_with_the_oracle_and_deny_always_wins(data):
    scope = data.draw(scopes())
    for _ in range(12):
        ip = str(data.draw(addr_near(scope_nets(scope))))
        allowed = scope.allows(ip)
        assert allowed == oracle_allows(scope, ip), (scope, ip)
        assert scope.in_site(ip) == oracle_site(scope, ip), (scope, ip)
        assert scope.is_fragile(ip) == oracle_fragile(scope, ip), (scope, ip)
        if any(IPv4(ip) in d for d in scope.deny):
            assert not allowed and not scope.in_site(ip), (scope, ip)
        if allowed and not scope.name_addresses.names_for(ip):
            assert any(IPv4(ip) in a for a in scope.allow), (scope, ip)   # nothing outside allow
        assert scope.via_name_only(ip) == (allowed and not oracle_site(scope, ip)), (scope, ip)


@FUZZ
@given(data=st.data())
def test_no_other_spelling_of_an_address_is_ever_in_scope(data):
    scope = data.draw(scopes())
    addr = data.draw(addr_near(scope_nets(scope)))
    for text in spellings(addr):
        if text != str(addr):
            assert parse_ipv4(text) is None, text
            assert not scope.allows(text) and not scope.in_site(text), text
            assert not scope.is_fragile(text), text


@FUZZ
@given(data=st.data())
def test_hosts_of_a_range_are_only_in_scope_addresses(data):
    scope = data.draw(scopes())
    parent = data.draw(st.sampled_from(scope.allow + DOC))
    cidr = data.draw(net_inside(parent).filter(lambda n: n.prefixlen >= 22))
    # one address the range really holds (cidr.network_address + 1 overflowed for 255.255.255.255/32: a
    # test bug Hypothesis found on 23 Nov, the scope code was never reached)
    exclude = {str(next(iter(cidr.hosts())))} if cidr.num_addresses > 1 else set()
    if not any(cidr.subnet_of(a) for a in scope.allow):
        with pytest.raises(ValueError):
            scope.hosts(str(cidr), links=())
        return
    got = scope.hosts(str(cidr), exclude=exclude, links=())
    assert not exclude & set(got)
    want = [str(h) for h in cidr.hosts() if oracle_allows(scope, str(h)) and str(h) not in exclude]
    assert got == want, (scope, cidr)


@FUZZ
@given(data=st.data())
def test_an_engagement_limit_only_ever_shrinks_the_scope(data):
    # the shape both callers narrow: a site scope as loaded, no limit yet (cli.py:305/344, :519)
    scope = replace(data.draw(scopes()), limit=None)
    ranges = [str(n) for n in data.draw(st.lists(any_net(), max_size=3))]
    narrow = scope.narrowed(ranges)
    for _ in range(12):
        ip = str(data.draw(addr_near(scope_nets(narrow))))
        if narrow.in_site(ip):
            assert scope.in_site(ip) and any(IPv4(ip) in Net(r) for r in ranges), (scope, ip)
        if narrow.allows(ip):
            assert scope.allows(ip), (scope, ranges, ip)


def test_narrowing_an_already_narrowed_scope_never_widens_it():
    """Found by FUZZ1: narrowed() used to replace the limit, so a second narrowing could widen."""
    names_only = Scope((Net("192.0.2.0/24"),), (), ()).narrowed([])    # an approval of names only
    assert not names_only.allows("192.0.2.5")
    assert not names_only.narrowed(["192.0.2.0/24"]).allows("192.0.2.5")


@pytest.fixture(scope="module")
def box(tmp_path_factory):
    """One run folder per test module (Hypothesis reruns a test body, not its fixtures)."""
    base = tmp_path_factory.mktemp("fuzz1")
    (base / "outside").mkdir()
    run = base / "run"
    (run / "tls").mkdir(parents=True)
    (run / "sub").mkdir()
    (run / "escape").symlink_to(base / "outside", target_is_directory=True)
    (base / "tpl" / "http" / "technologies").mkdir(parents=True)
    (base / "tpl" / "out").symlink_to(base / "outside", target_is_directory=True)
    return base


@FUZZ
@given(nets=st.lists(st.tuples(any_net(), st.ip_addresses(v=4)), max_size=6))
def test_a_scope_file_never_loads_wider_than_written(box, nets):
    path = box / "scope.allow"
    lines = []
    for net, addr in nets:
        written = net if addr in net and addr == net.network_address else f"{addr}/{net.prefixlen}"
        lines.append(str(written))
    path.write_text("".join(f"{line}  # c\n" for line in lines))
    widened = any(IPv4(t.split("/")[0]) != Net(t, strict=False).network_address for t in lines)
    if widened:
        with pytest.raises(ValueError, match="host bits set"):
            load_cidrs(path)
        return
    assert load_cidrs(path) == [Net(t) for t in lines]


# --- 1. grammar properties ----------------------------------------------------------------------

OUT_PATHS = ("x.json", "sub/y.json", "../x", "../../etc/passwd", "/etc/passwd", ".", "", "sub/..",
             "escape/x.json", "sub/../../x", "a/../../b", "~/x", "sub/./z.jsonl")
TEMPLATES = ("http/technologies", "http", "../x", "/etc", "http/../../x", "", ".", "out/x",
             "http/technologies/../../../x")
MISC = ("100", "1000", "full", "s", "c", "default", "vuln", "10s", "30s", "sha256", "md5",
        "parallel", "1", "2", "0", "3", "16", "32", "33", "256", "65535", "65536", "eth0",
        "all", "one", "off", "batch", "intrusive", "22", "80,443", "1-1000", "0-65535", "-1",
        "1,", ",", "٣", "smb", "ldap", "smtp", "telnet", *TESTSSL_STARTTLS)
FOREIGN = ("-iL", "-iR", "-T4", "-T5", "-T3", "--min-rate", "-oN", "-oA", "-rl", "-rate", "-c",
           "-t", "-retries", "-l", "-list", "-M", "-x", "-A", "--privileged", "-headless",
           "-tags", "-etags", "-ni", "-duc", "--localnet", "--file", "--logfile", "--ip",
           "--warnings", "--connect-timeout", "-per-host-rate-limit", "-irr", "--", "-",
           # NEXT 361: nuclei's raw request/response switches (the grammar forces -omit-raw; a caller sets none)
           "-include-rr", "-omit-raw", "-or", "-sresp", "-store-resp", "-srd", "-store-resp-dir")
ALL_FLAGS = tuple(sorted({f for g in GRAMMARS.values() for f in (*g.bare, *g.valued)}
                         | set(FOREIGN)))


@st.composite
def values(draw, scope: Scope, ctx: Ctx) -> str:
    """One value a caller might put after a flag or as a target: mostly near the scope's edges."""
    nets = scope_nets(scope) + tuple(Net(a) for _, addrs in scope.name_addresses.pairs
                                     for a in addrs)
    ip = draw(addr_near(nets))
    ip_text = draw(st.sampled_from(spellings(ip))) if draw(st.integers(0, 5)) == 0 else str(ip)
    name = draw(st.sampled_from(KNOWN + STRANGERS))
    host = draw(st.sampled_from((ip_text, ip_text, name)))
    port = draw(st.sampled_from(("443", "8443", "22", "1", "0", "65535", "65536", "٣", "")))
    hostport = f"{host}:{port}" if port else host
    scheme = draw(st.sampled_from(("http", "https", "ftp", "file", "HTTP")))
    suffix = draw(st.sampled_from(("", "", "/", "/x", "?q=1", "#f", "/../")))
    userinfo = draw(st.sampled_from(("", "", "u:p@")))
    kind = draw(st.integers(0, 11))
    if kind == 0:
        return ip_text
    if kind == 1:
        return ",".join(str(draw(addr_near(nets))) for _ in range(draw(st.integers(1, 3))))
    if kind == 2:
        return hostport
    if kind == 3:
        return f"{scheme}://{userinfo}{hostport}{suffix}"
    if kind == 4:
        return draw(st.sampled_from((f"Host: {name}", f"host:{name}", f"Host: {name}:80",
                                     f"Host: {name}\r\nX: y", f"Host:  {name}", f"Host: {ip}")))
    if kind == 5:
        return name
    if kind == 6:
        rel = draw(st.sampled_from(OUT_PATHS))
        return str(ctx.run_dir / rel) if draw(st.booleans()) else rel
    if kind == 7:
        return draw(st.sampled_from(TEMPLATES))
    if kind == 8:
        return draw(st.sampled_from(ALL_FLAGS))
    if kind == 9:
        return draw(st.text(alphabet="019.:/-,ax ", max_size=10))
    return draw(st.sampled_from(MISC))


def _closure(run) -> dict:
    """The values a closure validator (`one_of`, `int_between`) closed over: its whole rule."""
    return dict(zip(run.__code__.co_freevars,
                    (c.cell_contents for c in run.__closure__ or ())))


@st.composite
def typed(draw, check, scope: Scope, ctx: Ctx) -> str:
    """A value shaped for this validator (so the allow path is reached), still drawn on the
    scope's edges; one time in five an untyped value instead."""
    if draw(st.integers(0, 4)) == 4:
        return draw(values(scope, ctx))
    nets = scope_nets(scope) + tuple(Net(a) for _, addrs in scope.name_addresses.pairs
                                     for a in addrs)
    ip = str(draw(addr_near(nets)))
    name = draw(st.sampled_from(KNOWN + STRANGERS))
    port = draw(st.sampled_from(("443", "8443", "22", "0", "65536")))
    if check is cred_target:
        # the clause's hosts, mostly one the grammar must allow (else the allow path is never
        # reached); the rest of the pool and the scope's edges are the refused cases
        pool = sorted(ctx.cred_hosts)
        legal = [a for a in pool if oracle_allows(scope, a) and not oracle_fragile(scope, a)]
        if legal and draw(st.integers(0, 3)) != 0:
            return draw(st.sampled_from(legal))
        return draw(st.sampled_from(pool)) if pool else ip
    if check is cred_user:
        return draw(st.sampled_from(("scan-svc", "LAB.svc", "svc-1")))
    if check is cred_domain:
        return draw(st.sampled_from(("LAB", "corp.example", "ad-1.example")))
    cells = _closure(check)
    if "choices" in cells:
        return draw(st.sampled_from(cells["choices"]))
    if "lo" in cells:
        lo, hi = cells["lo"], cells["hi"]
        return str(draw(st.sampled_from((lo, (lo + hi) // 2, hi))))
    if check in (target_ip, ip_pin):
        return ip
    if check is target_ip_list:
        return ",".join(str(draw(addr_near(nets))) for _ in range(draw(st.integers(1, 3))))
    if check is target_hostport:
        return f"{ip}:{port}"
    if check is target_url:
        scheme = draw(st.sampled_from(("http", "https")))
        return f"{scheme}://{ip}" + draw(st.sampled_from(("", "/", f":{port}")))
    if check is target_pinned_hostport:
        host = draw(st.sampled_from((ip, ip, name)))
        return draw(st.sampled_from((f"{host}:{port}", host, f"https://{host}:{port}")))
    if check is out_path:
        rel = draw(st.sampled_from(OUT_PATHS))
        return str(ctx.run_dir / rel) if draw(st.booleans()) else rel
    if check is template:
        return draw(st.sampled_from(TEMPLATES))
    if check is host_header:
        return f"Host: {name}"
    if check is sni_name:
        return name
    return draw(st.sampled_from(MISC))


@st.composite
def calls(draw, tool: str, scope: Scope, ctx: Ctx) -> list[str]:
    """A call built from this grammar's own flags with values shaped for them and drawn on the
    scope's edges, foreign flags and stray tokens mixed in; it usually opens with the lead.
    A credentialed call carries every required flag (r2 finding 11): --target drawn from the
    clause's hosts, --out the reader's own object for that same target, so the allow path is
    reachable at all; the extra loop below still duplicates, drops and strays tokens."""
    g = GRAMMARS[tool]
    args = list(g.lead) if draw(st.integers(0, 9)) != 9 else []

    def valued(flag: str) -> list[str]:
        return [flag, draw(typed(g.valued[flag], scope, ctx))]

    if isinstance(g, CredGrammar):
        target = draw(typed(g.valued["--target"], scope, ctx))
        required = {flag: draw(typed(g.valued[flag], scope, ctx)) for flag in g.required}
        required["--target"] = target
        required["--out"] = f"winreg/{target}.json"     # nit 7: the reader's own object only
        if draw(st.booleans()):
            required["--domain"] = draw(typed(g.valued["--domain"], scope, ctx))
        for flag, value in required.items():
            if flag == "--out" and draw(st.booleans()):
                value = str(ctx.run_dir / value)
            args += [flag, value]
    else:
        for flag in sorted(g.required_any | g.target_flags):
            if draw(st.integers(0, 3)) != 3:
                args += valued(flag) if flag in g.valued else [flag]
    for _ in range(draw(st.integers(0, 5))):
        kind = draw(st.integers(0, 9))
        if kind <= 2 and g.bare:
            args.append(draw(st.sampled_from(sorted(g.bare))))
        elif kind <= 7 and g.valued:
            args += valued(draw(st.sampled_from(sorted(g.valued))))
        elif kind == 8:
            args.append(draw(values(scope, ctx)))                   # a stray value
        else:
            args.append(draw(st.sampled_from(ALL_FLAGS)))
    if g.positional is not None:
        most = 1 if g.single_target_last and draw(st.integers(0, 4)) != 4 else 3
        args += [draw(typed(g.positional, scope, ctx))
                 for _ in range(draw(st.integers(min(1, most), most)))]
    return args


def host_of(target: str) -> str:
    if "://" in target:
        return urlsplit(target).hostname or ""
    return target.partition(":")[0]


SEGMENTS = ("..", ".", "sub", "escape", "out", "http", "technologies", "x.json", "", "~", "etc")


@FUZZ
@given(parts=st.lists(st.sampled_from(SEGMENTS), max_size=6), absolute=st.booleans())
def test_an_output_or_template_path_never_leaves_its_folder(box, parts, absolute):
    """Symlinked folders (`escape`, `out`) point outside; `..` climbs; nothing resolves out."""
    ctx = Ctx(Scope((), (), ()), box / "run", box / "tpl")
    rel = "/".join(parts)
    for root, check, value in ((ctx.run_dir, out_path, str(ctx.run_dir / rel) if absolute else rel),
                               (ctx.templates_dir, template, rel)):
        try:
            got = check(value, ctx)
        except Refused:
            continue
        resolved = (root.resolve() / got).resolve()
        assert resolved != root.resolve() and resolved.is_relative_to(root.resolve()), value


def assert_allowed_call_is_safe(tool: str, final: list[str], targets: list[str], ctx: Ctx):
    g, scope = GRAMMARS[tool], ctx.scope
    head = [*g.lead, *g.forced_before]
    assert final[: len(head)] == head, final
    if g.forced:
        assert final[-len(g.forced):] == list(g.forced), final
    middle = final[len(head): len(final) - len(g.forced)]
    named, flag_values, seen_targets, i = set(), {}, [], 0
    root, tpl = ctx.run_dir.resolve(), ctx.templates_dir.resolve()

    def check_target(value: str, check):
        for part in value.split(","):
            host = host_of(part)
            if "://" in part:
                parts = urlsplit(part)
                assert parts.scheme in ("http", "https") and not parts.username, final
                assert parts.path in ("", "/") and not parts.query, final
            if parse_ipv4(host) is not None:
                assert oracle_allows(scope, host), (final, host)
            else:
                assert ctx.names.known(host), (final, host)    # only a name this run resolved
                named.add(host)
        if check is cred_target:        # r2 finding 11: in scope is not enough for a login
            assert value in ctx.cred_hosts, (final, value)
            assert not oracle_fragile(scope, value), (final, value)
        seen_targets.append(value)

    while i < len(middle):
        token = middle[i]
        if token in g.bare:
            i += 1
            continue
        if token in g.valued:
            value, check = middle[i + 1], g.valued[token]
            flag_values.setdefault(token, []).append(value)
            if check is ip_pin and value == "one":
                pass                                             # the guard's own "resolve nothing"
            elif check in TARGET_KIND:
                check_target(value, check)
            elif check is out_path:
                resolved = Path(value).resolve()
                assert resolved != root and resolved.is_relative_to(root), (final, value)
                if isinstance(g, CredGrammar):     # nit 7: the reader's own object only
                    assert resolved == (root / "winreg" / f"{targets[0]}.json").resolve(), \
                        (final, value)
            elif check is template:
                resolved = (tpl / value).resolve()
                assert resolved != tpl and resolved.is_relative_to(tpl), (final, value)
            elif check in NAME_KIND:
                m = HOST_HEADER.fullmatch(value)
                named.add(m.group(1) if m else value)
            assert not value.startswith("-"), final
            i += 2
            continue
        # anything else is a positional target, or a token the grammar never explained
        assert g.positional is not None and not token.startswith("-"), (final, token)
        check_target(token, g.positional)
        i += 1
    for flag, got in flag_values.items():
        assert len(got) == 1 or flag in g.repeatable, (final, flag)
    assert all(t in seen_targets or t in middle for t in targets), (final, targets)
    if tool == "nxc":
        assert len(flag_values.get("-t", [])) == 1 and 1 <= int(flag_values["-t"][0]) <= 32
    if named:                                   # a name call: one known name, pinned, not fragile
        assert len(named) == 1, (final, named)
        name = next(iter(named))
        addrs = ctx.names.addresses(name)
        assert addrs, (final, name)
        if g.name_pinned is not None:
            pins = [v for v in flag_values.get(g.name_pinned, []) if v != "one"]
        else:
            pins = [urlsplit(t).hostname or "" for t in targets if "://" in t]
        assert pins, (final, name)
        for pin in pins:
            assert pin in addrs and oracle_allows(scope, pin), (final, name, pin)
            assert not oracle_fragile(scope, pin), (final, name, pin)


PER_CALL = sorted(t for t in GRAMMARS if t != "testssl-mass")


@pytest.mark.parametrize("tool", PER_CALL)
def test_an_allowed_call_has_only_in_scope_targets_and_run_outputs(box, tool):
    allowed: list[int] = []

    @FUZZ
    @given(data=st.data())
    def prop(data):
        scope = data.draw(scopes(min_allow=1))
        cred = data.draw(cred_pool(scope)) if tool == "winreg-inv" else frozenset()
        ctx = Ctx(scope, box / "run", box / "tpl", scope.name_addresses, cred_hosts=cred)
        args = data.draw(calls(tool, scope, ctx))
        try:
            final, targets = GRAMMARS[tool].vet(args, ctx)
        except Refused:
            return
        allowed.append(1)
        assert_allowed_call_is_safe(tool, final, targets, ctx)

    prop()
    assert allowed, f"{tool}: the fuzzer never reached the allow path"


NAME_TOOLS = sorted(t for t, g in GRAMMARS.items() if g.name_flags or g.name_pinned)


@st.composite
def name_calls(draw, tool: str, scope: Scope, ctx: Ctx) -> list[str]:
    """A call naming a host the way the web and tls stages do, with the name, its pin, a second
    target or a second name drawn so that some calls break the name rule and some keep it."""
    name = draw(st.sampled_from(KNOWN + STRANGERS))
    own = ctx.names.addresses(name) or ctx.names.addresses(KNOWN[0])
    pin = draw(st.sampled_from((*own, str(draw(addr_near(scope_nets(scope)))))))
    other = draw(st.sampled_from((None, None, str(draw(addr_near(scope_nets(scope)))), *own)))
    second_name = draw(st.sampled_from((None, None, *KNOWN, *STRANGERS)))
    if tool == "testssl":
        args = ["--ip", pin] if draw(st.integers(0, 5)) != 5 else []
        if other is not None and draw(st.booleans()):
            args += ["--ip", other]
        args += draw(st.sampled_from((["--protocols"], [], ["--quiet", "--vulnerable"])))
        host = draw(st.sampled_from((name, name, second_name or name, pin)))
        return args + [draw(st.sampled_from((f"{host}:443", host, f"https://{host}:443")))]
    args = ["-u", f"https://{pin}"] + draw(st.sampled_from((["-as"], ["-t", "http/technologies"])))
    if other is not None:
        args += ["-u", f"http://{other}"]
    header, sni = draw(st.sampled_from(((True, True), (True, False), (False, True))))
    args += ["-H", f"Host: {name}"] if header else []
    args += ["-sni", name] if sni else []
    if second_name is not None:
        args += draw(st.sampled_from((["-H", f"Host: {second_name}"], ["-sni", second_name])))
    if tool == "httpx":
        args = [a for a in args if a not in ("-as", "-t", "http/technologies")]
    return args


@pytest.mark.parametrize("tool", NAME_TOOLS)
def test_an_allowed_name_call_names_one_run_host_pinned_to_its_own_address(box, tool):
    allowed, named = [], []

    @FUZZ
    @given(data=st.data())
    def prop(data):
        scope = data.draw(scopes(min_allow=1))
        if not scope.name_addresses.pairs:      # this test is about names: the run resolved one
            ip = str(data.draw(addr_near(scope_nets(scope))))
            scope = scope.with_names(NameMap(((KNOWN[0], (ip,)),)))
        ctx = Ctx(scope, box / "run", box / "tpl", scope.name_addresses)
        args = data.draw(name_calls(tool, scope, ctx))
        try:
            final, targets = GRAMMARS[tool].vet(args, ctx)
        except Refused:
            return
        allowed.append(1)
        named.extend(call_names(final, ctx))
        assert_allowed_call_is_safe(tool, final, targets, ctx)

    prop()
    assert allowed and named, f"{tool}: the fuzzer never reached an allowed name call"


def write_targets(ctx: Ctx, text: str) -> None:
    path = mass_targets_path(ctx)
    if path.exists() or path.is_symlink():
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, text.encode("utf-8"))
    os.close(fd)


@FUZZ
@given(data=st.data())
def test_testssl_mass_accepts_a_file_only_when_every_line_is_in_scope(box, data):
    scope = data.draw(scopes(min_allow=1))
    ctx = Ctx(scope, box / "run", box / "tpl", scope.name_addresses)
    lines = []
    for _ in range(data.draw(st.integers(1, 4))):
        host = data.draw(st.one_of(addr_near(scope_nets(scope)).map(str),
                                   st.sampled_from(KNOWN + STRANGERS)))
        target = f"{host}:{data.draw(st.sampled_from(('443', '636', '0', '65536')))}"
        starttls = data.draw(st.sampled_from((None, None, "ldap", "telnet")))
        line = mass_line(target, starttls, ctx)
        tweak = data.draw(st.integers(0, 6))
        if tweak == 1:
            line = line.replace(" --vulnerable", " --ip " + host + " --vulnerable")
        elif tweak == 2:
            line = line.replace(str(ctx.run_dir.resolve()), str(ctx.run_dir / "escape" / ".."))
        elif tweak == 3:
            line = line + " " + data.draw(st.sampled_from(ALL_FLAGS + MISC))
        lines.append(line)
    write_targets(ctx, "\n".join(lines) + "\n")
    args = ["--quiet", "--file", str(mass_targets_path(ctx)), "--mode", "parallel"]
    try:
        final, targets = GRAMMARS["testssl-mass"].vet(args, ctx)
    except Refused:
        return
    assert final[-4:] == ["--file", str(mass_targets_path(ctx)), "--mode", "parallel"], final
    assert len(targets) == len(lines)
    for target, line in zip(targets, lines):
        ip, _, port = target.partition(":")
        assert oracle_allows(scope, ip) and 1 <= int(port) <= 65535, (target, scope)
        assert line.endswith(" " + target) and "--ip" not in line.split(), line
        for tok in line.split():
            if tok.startswith("/"):
                assert Path(tok).resolve().is_relative_to(mass_targets_path(ctx).parent), line


# --- 3. the credentialed grammar, one fault class per Hypothesis run (r2 finding 11) ------------
# The mixed property above reaches winreg-inv's allow path, but Hypothesis skews a class drawn
# inside one example, so a single validator that stopped refusing its fault would rarely be
# exercised. One run per class, with the scope bent so the fault is real, gives every refusal
# its own examples; each of the reviewer's five validator mutants fails the classes it weakens.

CRED_FAULTS = (None, "fragile", "autofragile", "denied", "outside", "unapproved", "out", "pw",
               "timeout", "user", "dup", "drop", "stray", "foreign")
CRED_FLAGS = {"--target", "--user", "--domain", "--password-env", "--timeout", "--out"}
CRED_REQUIRED = {"--target", "--user", "--password-env", "--timeout", "--out"}


@st.composite
def cred_call_for(draw, fault, target: str, scope: Scope, ctx: Ctx) -> list[str]:
    """One complete reader call for one fault class: the legal call with that fault made real,
    every other value typed, and the flags in a random order."""
    call = {"--target": target,
            "--user": draw(st.sampled_from(("scan-svc", "LAB.svc", "a" * 64))),
            "--password-env": "SCAN_WINREG_PASSWORD",
            "--timeout": str(draw(st.sampled_from((10, 60, 300)))),
            "--out": f"winreg/{target}.json"}
    if draw(st.booleans()):
        call["--domain"] = draw(st.sampled_from(("LAB", "corp.example")))
    if fault == "out":                      # anywhere but the reader's own object (nit 7)
        head, last = target.rsplit(".", 1)
        other = f"{head}.{(int(last) + 1) % 256}"       # another host's object, in the run folder
        call["--out"] = draw(st.sampled_from((*OUT_PATHS, "run.json", "ports.json",
                                              f"winreg/{other}.json", "winreg/.json")))
    elif fault == "pw":
        call["--password-env"] = draw(st.sampled_from(("PATH", "SCAN_OTHER",
                                                       "SCAN_WINREG_PASSWORD2", "")))
    elif fault == "timeout":
        call["--timeout"] = draw(st.sampled_from(("9", "301", "60.0", " 60", "-1")))
    elif fault == "user":
        call["--user"] = draw(st.sampled_from(("a b", "a" * 65, "-x", "usеr", "x\n")))
    if draw(st.booleans()) and call["--out"] and not call["--out"].startswith("/"):
        call["--out"] = str(ctx.run_dir / call["--out"])       # the absolute spelling too
    order = draw(st.permutations(sorted(call)))
    args = [tok for flag in order for tok in (flag, call[flag])]
    if fault == "dup":
        flag = draw(st.sampled_from(sorted(call)))
        args += [flag, call[flag]]
    elif fault == "drop":
        del args[draw(st.integers(0, len(args) - 1))]
    elif fault == "stray":
        args.insert(draw(st.integers(0, len(args))), draw(values(scope, ctx)))
    elif fault == "foreign":
        args.insert(draw(st.integers(0, len(args))), draw(st.sampled_from(ALL_FLAGS)))
    return args


def assert_cred_call_is_safe(final: list[str], targets: list[str], ctx: Ctx) -> None:
    """The generic safety rule, plus the credentialed reader's own: one legal flag each, its
    target in scope, not fragile and in the clause's hosts, its output the reader's own object."""
    assert_allowed_call_is_safe("winreg-inv", final, targets, ctx)
    scope, root = ctx.scope, ctx.run_dir.resolve()
    assert final[0] == str(WINREG_INV_SCRIPT), final
    body = final[1:]
    pairs = dict(zip(body[::2], body[1::2]))
    assert len(body) % 2 == 0 and len(pairs) == len(body) // 2, final       # each flag once
    assert set(pairs) <= CRED_FLAGS, final
    assert CRED_REQUIRED <= set(pairs), final
    target = pairs["--target"]
    assert targets == [target], (final, targets)
    assert oracle_allows(scope, target) and not oracle_fragile(scope, target), (final, target)
    assert target in ctx.cred_hosts, (final, target)
    out = Path(pairs["--out"]).resolve()
    assert out == (root / "winreg" / f"{target}.json").resolve(), final    # nit 7
    assert pairs["--password-env"] == "SCAN_WINREG_PASSWORD", final
    assert 10 <= int(pairs["--timeout"]) <= 300, final


@pytest.mark.parametrize("fault", CRED_FAULTS, ids=str)
def test_an_allowed_credentialed_call_is_safe_for_every_fault_class(box, fault):
    """r2 finding 11 (the reviewer's per-fault design): one Hypothesis run per class, 60 examples,
    the scope bent so the fault is real. An allowed call must satisfy every rule; a validator
    that stops refusing its class lets one through and is caught here."""
    allowed, tried = [], []

    @settings(FUZZ, max_examples=60)
    @given(data=st.data())
    def prop(data):
        scope = data.draw(scopes(min_allow=1))
        cands = [str(net.network_address + k) for net in scope.allow
                 for k in (1, 2) if net.num_addresses > k]
        cands.append(str(data.draw(addr_near(scope.allow))))
        legal = [a for a in cands if oracle_allows(scope, a) and not scope.is_fragile(a)]
        if not legal:
            return
        target = data.draw(st.sampled_from(legal))
        if fault == "fragile":
            scope = replace(scope, fragile=scope.fragile + (Net(target),))
        elif fault == "autofragile":
            scope = replace(scope, auto_fragile=scope.auto_fragile | {target})
        elif fault == "denied":
            scope = replace(scope, deny=scope.deny + (Net(target),))
        elif fault == "outside":
            target = str(data.draw(addr_near(scope_nets(scope))))
            if oracle_allows(scope, target):
                return                     # this draw landed in scope: not the fault
        hostile = {str(data.draw(addr_near(scope_nets(scope)))) for _ in range(2)}
        cred = frozenset(hostile | {target} if fault != "unapproved" else hostile - {target})
        ctx = Ctx(scope, box / "run", box / "tpl", scope.name_addresses, cred_hosts=cred)
        args = data.draw(cred_call_for(fault, target, scope, ctx))
        tried.append(1)
        try:
            final, targets = GRAMMARS["winreg-inv"].vet(args, ctx)
        except Refused:
            return
        allowed.append(1)
        assert_cred_call_is_safe(final, targets, ctx)
        if fault == "autofragile":
            assert final[final.index("--target") + 1] not in scope.auto_fragile, final

    prop()
    assert tried, f"{fault}: never built a call"
    if fault is None:
        assert len(allowed) >= 10, "the legal call is rarely allowed"
