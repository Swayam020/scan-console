"""Allow-only argument grammars, one per tool.

A call is accepted only if every token is explained by the tool's grammar. Targets must be
literal in-scope IPv4 (scope.allow minus scope.deny); output paths must resolve inside the run
folder; rate and concurrency flags are forced by the grammar or the guard and can never be
supplied by a caller. A call may name one of this run's host names instead — as a Host header, an
SNI name or testssl's own URI — but only pinned to one of the addresses the run resolved that name
to (see `_vet_name_call`); a bare hostname a tool would resolve itself is never accepted.
Adding a flag means adding it here, with a test.
"""
import os
import re
import shlex
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from scanengine.scope import NameMap, Scope, parse_ipv4


class Refused(Exception):
    """The guard refused a call; str(exc) says why."""


class InputRefused(Refused):
    """A testssl-mass targets file past one of its two caps. The stage chunks under those caps before it writes the
    file (self-fixing scans §4.3), so after that this is a stage bug: no code handles it, and `Guard.call` re-raises
    the same object after its REFUSED line. The duplicate refusal stays plain `Refused`."""


@dataclass(frozen=True)
class Ctx:
    scope: Scope
    run_dir: Path
    templates_dir: Path
    names: NameMap = NameMap()      # what this run's name targets resolved to; empty = no names
    # the hosts this run's engagement approved for a credentialed method (cred_hosts at run time:
    # scope.allow minus deny, minus fragile): a credentialed tool's target must be one of these
    cred_hosts: frozenset[str] = frozenset()


Validator = Callable[[str, Ctx], str]


def target_ip(value: str, ctx: Ctx) -> str:
    if not ctx.scope.allows(value):
        raise Refused(f"target {value!r} is not an in-scope literal IPv4")
    return value


def cred_target(value: str, ctx: Ctx) -> str:
    """A credentialed tool's target: in scope (deny wins) AND one of the hosts the engagement's
    clause approved. Fragile is refused by name, since it is the one refusal an operator is most
    likely to have meant to work around."""
    target_ip(value, ctx)
    if ctx.scope.is_fragile(value):
        raise Refused(f"{value} is fragile: never logged into")
    if value not in ctx.cred_hosts:
        raise Refused(f"{value} is not an approved credentialed host")
    return value


CRED_USER = re.compile(r"[A-Za-z0-9._-]{1,64}")
CRED_DOMAIN = re.compile(r"[A-Za-z0-9.-]{1,64}")


def cred_user(value: str, ctx: Ctx) -> str:
    if CRED_USER.fullmatch(value) is None:
        raise Refused(f"user {value!r} must be 1 to 64 of A-Z a-z 0-9 . _ -")
    return value


def cred_domain(value: str, ctx: Ctx) -> str:
    if CRED_DOMAIN.fullmatch(value) is None:
        raise Refused(f"domain {value!r} must be 1 to 64 of A-Z a-z 0-9 . -")
    return value


def target_ip_list(value: str, ctx: Ctx) -> str:
    for part in value.split(","):
        target_ip(part, ctx)
    return value


# a port as a stage writes it: plain ASCII digits, so a stray "٣" or "²" is a refusal and never a
# ValueError out of int() (a stage crash reported as `failed: ValueError: …`, not an audited refusal)
ASCII_PORT = re.compile(r"[0-9]{1,5}")


def _port_ok(port: str) -> bool:
    return ASCII_PORT.fullmatch(port) is not None and 1 <= int(port) <= 65535


def _url_target(value: str, ctx: Ctx, name_ok: bool = False) -> str:
    """An http(s) URL target: no userinfo, no path or query, a port in range, and the host part a
    plain literal. `name_ok` (testssl's own URI, which carries its own pin) also accepts one of
    this run's names in the host position."""
    try:
        parts = urlsplit(value)
    except ValueError:
        raise Refused(f"target {value!r} is not a valid URL") from None
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        raise Refused(f"target {value!r} must be http(s)://<IPv4>[:port]")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise Refused(f"target {value!r} must not carry a path or query")
    try:
        port = parts.port
    except ValueError:
        raise Refused(f"target {value!r} has an invalid port") from None
    if port is not None and not 1 <= port <= 65535:      # 0 is inside urlsplit's range, not a port
        raise Refused(f"target {value!r} has an invalid port")
    host = parts.hostname or ""
    if parts.netloc != (host if port is None else f"{host}:{port}"):
        raise Refused(f"target {value!r} host part is not a plain IPv4")
    if name_ok and parse_ipv4(host) is None:
        _name_is_a_run_target(value, host, ctx)
    else:
        target_ip(host, ctx)
    return value


def target_url(value: str, ctx: Ctx) -> str:
    return _url_target(value, ctx)


def target_hostport(value: str, ctx: Ctx) -> str:
    host, sep, port = value.partition(":")
    if sep and not _port_ok(port):
        raise Refused(f"target {value!r} has an invalid port")
    target_ip(host, ctx)
    return value


# an already normalised A-label hostname (Task 1 normalises what a run is given; the grammar never
# normalises, it only refuses one that is not already normalised). An IPv4 matches it too, so a
# validator checks for an address first.
# Every label 1-63 characters, no hyphen at either edge (RFC 1123), so `a.example.com` is a name.
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
NAME_SPEC = re.compile(LABEL + r"(?:\." + LABEL + r")+")
# exactly one Host header, one space or none, no port, no second header, no CR or LF
HOST_HEADER = re.compile(r"[Hh]ost: ?(" + NAME_SPEC.pattern + ")")


def _name_is_a_run_target(value: str, host: str, ctx: Ctx) -> None:
    if not NAME_SPEC.fullmatch(host) or not ctx.names.known(host):
        raise Refused(f"hostname target {value!r} is not a run target: a bare hostname would "
                      "be resolved by the tool itself")


def host_header(value: str, ctx: Ctx) -> str:
    """The whole value is one Host header naming a host: whether that name is one of this run's
    targets, and pinned, is the name rule in `Grammar._vet_name_call`."""
    if HOST_HEADER.fullmatch(value) is None:
        raise Refused(f"host header {value!r} must be exactly 'Host: <hostname>', no port, "
                      "no other header")
    return value


def sni_name(value: str, ctx: Ctx) -> str:
    if NAME_SPEC.fullmatch(value) is None:
        raise Refused(f"SNI name {value!r} is not a plain lowercase hostname")
    return value


def ip_pin(value: str, ctx: Ctx) -> str:
    """testssl's `--ip`: an in-scope literal IPv4 — the address the call's name is pinned to."""
    return target_ip(value, ctx)


def target_pinned_hostport(value: str, ctx: Ctx) -> str:
    """testssl's target: an in-scope `ip:port` as always, or one of this run's names as
    `NAME:port` or `scheme://NAME:port`; the name's pin is the call's own `--ip`."""
    if "://" in value:
        return _url_target(value, ctx, name_ok=True)
    host, sep, port = value.partition(":")
    if sep and not _port_ok(port):
        raise Refused(f"target {value!r} has an invalid port")
    if parse_ipv4(host) is None:
        _name_is_a_run_target(value, host, ctx)
        return value
    return target_hostport(value, ctx)                # ip:port, exactly as before names existed


def _named_host(value: str) -> str | None:
    """The hostname a token names, or None: a `Host: NAME` header, a plain NAME, `NAME:port` or
    `scheme://NAME[:port]`. An address, an output path and a flag's keyword name no host."""
    match = HOST_HEADER.fullmatch(value)
    token = value.partition("://")[2] if "://" in value else value
    host = match.group(1) if match else token.split(":")[0]
    if parse_ipv4(host) is not None or NAME_SPEC.fullmatch(host) is None:
        return None
    return host


def call_names(args: list[str], ctx: Ctx) -> tuple[str, ...]:
    """The names a vetted call carries, for the audit line. Only a name this run's map knows
    counts, so an output path that reads like a host (`httpx.jsonl`) is not one; the name rule in
    `Grammar._vet_name_call` has already refused every other name the call carried."""
    found = (n for n in (_named_host(token) for token in args)
             if n is not None and ctx.names.known(n))
    return tuple(dict.fromkeys(found))


PINNED_CONFIG_DIR = ".tool-config"     # the engine's own tool config and exclusion list (guard.py), never an output path


def out_path(value: str, ctx: Ctx) -> str:
    root = ctx.run_dir.resolve()
    path = Path(value)
    resolved = (path if path.is_absolute() else root / path).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise Refused(f"output {value!r} must be a file inside the run folder")
    if resolved.is_relative_to(root / PINNED_CONFIG_DIR):      # NEXT 130 (5)
        raise Refused(f"output {value!r} is inside the pinned tool config folder {PINNED_CONFIG_DIR}")
    return str(resolved)


def template(value: str, ctx: Ctx) -> str:
    if "," in value:                      # nuclei splits -t on commas: `a.yaml,/tmp/x.yaml` names a template outside the tree
        raise Refused(f"template path {value!r} holds a comma")
    if any(c in value for c in "*?["):    # NEXT 352 safety final MIN-2: nuclei globs a -t value (findGlobPathMatches), so
        raise Refused(f"template path {value!r} holds a glob character")   # the guard's belt would vet a pattern
    root = ctx.templates_dir.resolve()
    resolved = (root / value).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise Refused(f"template path {value!r} is outside {root}")
    return value


PORT_SPEC = re.compile(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*")


def port_list(value: str, ctx: Ctx) -> str:
    if not PORT_SPEC.fullmatch(value) or any(not 1 <= int(n) <= 65535
                                             for n in re.findall(r"\d+", value)):
        raise Refused(f"port list {value!r} is invalid")
    return value


def iface(value: str, ctx: Ctx) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value):
        raise Refused(f"interface {value!r} is invalid")
    return value


def int_between(lo: int, hi: int) -> Validator:
    def check(value: str, ctx: Ctx) -> str:
        if not re.fullmatch(r"\d{1,6}", value) or not lo <= int(value) <= hi:
            raise Refused(f"value {value!r} must be a number from {lo} to {hi}")
        return value
    return check


def one_of(*choices: str) -> Validator:
    def check(value: str, ctx: Ctx) -> str:
        if value not in choices:
            raise Refused(f"value {value!r} must be one of {', '.join(choices)}")
        return value
    return check


@dataclass(frozen=True)
class Grammar:
    bare: frozenset[str] = frozenset()
    valued: dict[str, Validator] = field(default_factory=dict)
    target_flags: frozenset[str] = frozenset()   # valued flags whose value is a scan target
    positional: Validator | None = None          # validator for non-flag tokens (targets)
    lead: tuple[str, ...] = ()                   # fixed leading tokens, e.g. nxc's "smb"
    required_any: frozenset[str] = frozenset()   # at least one of these flags must appear
    forced: tuple[str, ...] = ()                 # appended by the guard, never by the caller
    # (flag, value) pairs the guard appends when the caller did not give that flag; a caller can
    # lower the default but never stack a second one (no valued flag may be given twice unless it
    # is listed as repeatable below)
    defaults: tuple[tuple[str, str], ...] = ()
    # valued flags a call may give more than once, because the tool takes that flag per target or
    # per template (nuclei/httpx -u per URL, nuclei -t per template). Everything else is a refusal
    # the second time: two -oX or two -t for nxc mean two values, one of them silently winning,
    # and the audit record shows both.
    repeatable: frozenset[str] = frozenset()
    # forced tokens the guard puts straight after the lead, before the caller's: for a tool that
    # stops parsing options at its target (testssl.sh: "URI comes last")
    forced_before: tuple[str, ...] = ()
    single_target_last: bool = False             # exactly one positional target, the final token
    # valued flags whose value names a host for this call (`-H`, `-sni`), and the flag carrying the
    # IP that name is pinned to (`--ip`), or None meaning the call's own target IPs are the pin.
    # Both default, so a grammar that never names a host vets exactly as it did.
    name_flags: frozenset[str] = frozenset()
    name_pinned: str | None = None
    # (flag, value) pairs the guard puts first, like forced_before, but the caller can replace one
    # by giving that flag: testssl's --ip, `one` for a range call and the address for a name call.
    # `defaults` would put them after the target, which testssl never reads (URI comes last).
    defaults_before: tuple[tuple[str, str], ...] = ()

    def _vet_name_call(self, rest: list[str], ctx: Ctx, targets: list[str]) -> None:
        """A call naming a host names one host, one this run resolved, and pinned: the address it
        was pinned to is one of that name's addresses and is not fragile — in that order, so a
        call naming a stranger alongside a target is refused for the stranger. Nothing here
        resolves: the run resolved the name at its start (scanengine.resolve), and a name the tool
        would resolve itself is a request to an address this run never scoped."""
        named, pins, i = [], [], 0
        while i < len(rest):
            token = rest[i]
            if token in self.valued and i + 1 < len(rest):
                value = rest[i + 1]
                if token in self.name_flags:
                    named.append(_named_host(value) or value)
                if token == self.name_pinned:
                    pins.append(value)
                i += 2
            elif self.positional is not None and not token.startswith("-"):
                name = _named_host(token)
                if name is not None:
                    named.append(name)
                i += 1
            else:
                i += 1
        if not named:
            # a range call: no name, nothing to pin. testssl sends to its --ip, so a pin the caller
            # gave on a call naming no host would send to an address the target never named
            # (review of #10, I-1); the range default `--ip one` is the guard's (defaults_before),
            # never in the caller's args
            if self.name_pinned is not None and self.name_pinned in rest:
                raise Refused(f"{self.name_pinned} pins a name call only")
            return
        # a name the run never resolved is refused by name, before the one-name rule: a call can
        # name one unknown host alongside one known one, and the unknown one is what the caller
        # got wrong; every message below says which host it refused.
        for n in dict.fromkeys(named):
            if not ctx.names.addresses(n):
                raise Refused(f"host {n} is not a target of this run")
        if len(set(named)) > 1:                      # which is why the web stage calls per name
            raise Refused(f"a call names one host, not {sorted(set(named))}")
        name = named[0]
        addrs = ctx.names.addresses(name)            # non-empty: every name above is one
        if self.name_pinned is None:
            pins = [urlsplit(t).hostname or "" for t in targets if "://" in t]
        if not pins:
            raise Refused(f"{name} is not pinned to an IPv4")
        for pin in pins:
            if pin not in addrs:
                raise Refused(f"host {name} is pinned to {pin}, which {name} does not "
                              "resolve to")
            if ctx.scope.is_fragile(pin):
                raise Refused(f"{pin} is fragile: no probes through {name}")

    def vet(self, args: list[str], ctx: Ctx) -> tuple[list[str], list[str]]:
        args = list(args)
        if args[: len(self.lead)] != list(self.lead):
            raise Refused(f"call must start with {' '.join(self.lead)!r}")
        out, targets, seen = [*self.lead, *self.forced_before], [], set()
        rest, i = args[len(self.lead):], 0
        while i < len(rest):
            token = rest[i]
            if token in self.bare:
                out.append(token)
                seen.add(token)
                i += 1
            elif token in self.valued:
                if token in seen and token not in self.repeatable:
                    raise Refused(f"{token} may be given once")
                if i + 1 >= len(rest):
                    raise Refused(f"{token} needs a value")
                if rest[i + 1].startswith("-"):   # parsers disagree on '-x' as a value: refuse
                    raise Refused(f"value for {token} must not start with '-'")
                out += [token, self.valued[token](rest[i + 1], ctx)]
                seen.add(token)
                if token in self.target_flags:
                    targets.append(rest[i + 1])
                i += 2
            elif self.positional is not None and not token.startswith("-"):
                out.append(self.positional(token, ctx))
                targets.append(token)
                i += 1
            else:
                raise Refused(f"argument {token!r} is not in the allow-only grammar")
        if self.required_any and not self.required_any & seen:
            raise Refused(f"one of {', '.join(sorted(self.required_any))} is required")
        if not targets:
            raise Refused("no target")
        if self.single_target_last and (len(targets) != 1 or rest[-1] != targets[0]):
            raise Refused("exactly one target, and it must come last")
        if self.name_flags or self.name_pinned is not None:
            self._vet_name_call(rest, ctx, targets)
        for flag, value in self.defaults:
            if flag not in seen:
                out += [flag, value]
        head = len(self.lead) + len(self.forced_before)
        pre = [tok for flag, value in self.defaults_before if flag not in seen
               for tok in (flag, value)]
        return [*out[:head], *pre, *out[head:]] + list(self.forced), targets


SSH_AUDIT_FORCED = ("--skip-rate-test",)       # NEXT 442: never the DHEat connection-rate burst


NUCLEI_EXCLUDED_TAGS = "intrusive,dos,fuzz,fuzzing,default-login,rce,sqli,oast,headless"
# NEXT 361: the keys of a nuclei hit that hold the raw exchange. -omit-raw (forced below) drops request + response;
# curl-command stays under it and repeats the request, which can carry a value the device returned (a later request of
# the template reusing an extracted token: loopback test /data/agentic/briefs/next361-omitraw/summary.txt). The guard
# drops all three from every nuclei output line (guard.scrub_raw_output, after each call and in the sweeps: the engine's run end and the console's, NEXT 383) and the carry drops them from an older run's.
NUCLEI_RAW_KEYS = frozenset({"request", "response", "curl-command"})

# The one nmap script set (NMAP-NOEXT-25N + NMAP-NOEXT-2, Swayam 25 Nov): the default scripts minus the
# `external` category and ftp-bounce. On nmap 7.993 `default` holds two external ones, http-open-proxy
# and socks-open-proxy: they make the target fetch an outside site, and the SOCKS one resolves that
# name from the scanner (nselib/proxy.lua). ftp-bounce (default, safe) resolves scanme.nmap.org from
# the scanner after an anonymous FTP login and sends the server a PORT command aimed at it
# (ftp-bounce.nse:33-38, 74-105). Nothing else is accepted for --script, so plain `default` is
# refused too. Checked over TCP connect scans only: UDP-only default scripts (dns-recursion asks a
# target's resolver for www.wikipedia.org) cannot run today; re-check this set if -sU is ever added.
NMAP_SCRIPTS = "default and not external and not ftp-bounce"

# testssl --starttls protocols we allow: the documented values we chose to support
# (testssl also documents lmtp, xmpp-server, telnet, nntp, sieve, irc — those are refused).
TESTSSL_STARTTLS = ("ldap", "smtp", "imap", "pop3", "ftp", "xmpp", "postgres", "mysql")

GRAMMARS: dict[str, Grammar] = {
    "nmap": Grammar(
        # connect scanning only: -sS/-sU (SYN, UDP) were dropped 14 Nov as unused — no stage passes
        # them, and either would need its own rate ceiling (spec §5 planned -sU for the `full`
        # profile; still unimplemented). --dns-servers went with them: every stage passes -n, so
        # nmap never resolves and a resolver address would have meant nothing.
        bare=frozenset({"-sT", "-sV", "-sn", "-Pn", "-n"}),
        valued={"-p": port_list, "--top-ports": int_between(1, 1000), "-oX": out_path,
                "--script": one_of(NMAP_SCRIPTS), "--stats-every": one_of("10s", "30s"),
                "--max-retries": int_between(0, 2)},
        positional=target_ip,
        # -T3 is the grammar's; --max-rate and --max-hostgroup are not here (SAFE2): the guard
        # injects the run's port_rate (naabu's own) and the bounded NMAP_HOSTGROUP_MAX after it.
        # Callers can't pass either (an unknown flag, in any spelling), nor --min-rate,
        # --min-hostgroup or --max-parallelism, and the guard refuses a call carrying a copy.
        forced=("-T3",)),
    "nuclei": Grammar(
        bare=frozenset({"-as", "-stats", "-sj", "-silent", "-nc"}),
        valued={"-u": target_url, "-t": template, "-jle": out_path, "-si": int_between(5, 60),
                "-H": host_header, "-sni": sni_name},
        # one -u per candidate URL and one -t per template: the web stage's whole pass is one call
        # (-H and -sni are per -u, so per call too: the stage makes one call per name)
        repeatable=frozenset({"-u", "-t", "-H", "-sni"}),
        target_flags=frozenset({"-u"}),
        name_flags=frozenset({"-H", "-sni"}),
        required_any=frozenset({"-t", "-as"}),
        # -rl/-c are not in the grammar: the guard injects the run's capped limits.
        # Callers can never pass them. -per-host-rate-limit is also refused: in nuclei
        # v3.11.1 it makes the global rate limit unlimited, and there is no numeric
        # per-host cap flag.
        # Redirects are the guard's (guard.py `_nuclei_limits`): `-fr`, `-dr`, `-mr`, `-fhr` are not in this grammar. A
        # template's own `redirects: true` follows ANY host, and `-fhr` compares a redirect with the request's own Host
        # (nuclei 3.11.1, loopback tests of 26 Nov, /data/agentic/briefs/next118/design.md (f)(g)(h)): the guard forces
        # `-fhr -mr 3` on a call with no -H and `-dr` on a call that carries -H, never both flags; `-fr -fhr` together
        # make nuclei exit. `-ept javascript`: a JS template can open any socket (NEXT 118 S1).
        # `-omit-raw` (NEXT 361): nuclei otherwise writes every hit's full request and response into its JSONL, and a
        # template whose proof is a file or session data the device returned would keep the client's secret in the run
        # folder and its copies. Nothing reads those fields; the hit keeps template id, matcher, matched-at and
        # extracted-results. -irr/-include-rr, -sresp and -srd (which would put the pairs back) are not in this grammar;
        # the curl-command it leaves is dropped by the guard after the call (NUCLEI_RAW_KEYS).
        forced=("-etags", NUCLEI_EXCLUDED_TAGS, "-ni", "-duc", "-ept", "dns,whois,javascript", "-omit-raw")),
}

GRAMMARS.update({
    # Explicit target list only: --localnet would also ARP the denied hosts.
    "arp-scan": Grammar(
        bare=frozenset({"--plain", "--quiet"}),
        valued={"-I": iface},
        positional=target_ip),
    "naabu": Grammar(
        bare=frozenset({"-json", "-silent", "-nc"}),
        valued={"-host": target_ip_list, "-p": port_list,
                "-top-ports": one_of("100", "1000", "full"), "-o": out_path,
                "-s": one_of("s", "c")},
        target_flags=frozenset({"-host"}),
        # -rate is not here either: the guard injects the run's port_rate (intensity), never above
        # the product ceiling, so a fragile network can be calmer than 300 pps. Callers can't pass
        # it (an unknown flag), and the guard refuses the call if a copy ever appears.
        # -duc: no update-server check from a client network (as nuclei; tools.py:28-30 for the probes)
        forced=("-c", "25", "-retries", "1", "-duc")),
    "httpx": Grammar(
        bare=frozenset({"-json", "-silent", "-nc", "-title", "-tech-detect", "-status-code",
                        "-tls-grab", "-web-server", "-irh"}),
        # -irh (incremental web Q1, 13 Nov): bare; adds the response headers httpx already received
        # to its own JSON row ("header" object), so the fingerprint can drop volatile ones (Date).
        # No value, no target, no path; it sends no extra request. Not -irr (raw request/response).
        # -hash sha256 (incremental web, 13 Nov): httpx hashes the body it already received and
        # writes hash.body_sha256; it sends no extra request. sha256 only: no other algorithm,
        # no comma list.
        valued={"-u": target_url, "-o": out_path, "-hash": one_of("sha256"),
                "-H": host_header, "-sni": sni_name},
        repeatable=frozenset({"-u", "-H", "-sni"}),      # one -u per URL, one -H/-sni per -u
        # -rl/-t are not here either: like nuclei's, the guard injects them from the run's
        # intensity, capped by HTTPX_RPS_MAX / HTTPX_THREADS_MAX. A caller can pass neither.
        target_flags=frozenset({"-u"}),
        name_flags=frozenset({"-H", "-sni"}),
        # -duc: no update-server check from a client network (found 25 Nov: httpx printed
        # "Current httpx version ... (latest)"); forced, so a caller cannot pass or drop it
        forced=("-duc",)),
    # NetExec: unauthenticated SMB fingerprint only. No -u/-p/-H, no modules, no actions.
    # Threads: nxc's own default is 256 concurrent hosts; at most 32, 16 unless the caller says.
    "nxc": Grammar(lead=("smb",), valued={"-t": int_between(1, 32)}, positional=target_ip,
                   defaults=(("-t", "16"),)),
    # testssl.sh: one ip:port (or one of this run's names, pinned) per call, protocol and
    # vulnerability checks, and (SPEC 353-S2) `--server-defaults`, the certificate read the tls
    # stage adds only where the scan holds no certificate. Its own options must precede the target,
    # so the guard's go first, --ip included: a range call gets the guard's `--ip one` (connect to
    # the target's own address), a name call gives its own pin and replaces it. `--nodns min` is the
    # guard's on every call (SPEC 353-S2 v2): testssl 3.2.5 otherwise looks up every target's PTR
    # (lets_roll -> determine_rdns) and, under --server-defaults, walks the DNS CAA records label by
    # label; `min` stops both (`none` is fatal with --ip one). A caller's --nodns, -n, -S or
    # --server_defaults is not in this grammar, so it is refused.
    "testssl": Grammar(
        bare=frozenset({"--quiet", "--protocols", "--vulnerable", "--server-defaults"}),
        valued={"--jsonfile": out_path, "--starttls": one_of(*TESTSSL_STARTTLS), "--ip": ip_pin},
        positional=target_pinned_hostport,
        forced_before=("--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout", "10",
                       "--nodns", "min"),
        defaults_before=(("--ip", "one"),),      # one pin per call: --ip is not repeatable
        name_pinned="--ip",
        single_target_last=True),
    # ssh-audit: the stage sends one ip:port per call (a second target makes ssh-audit exit 2, auditing nothing).
    # NEXT 442: --skip-rate-test is forced on every call. Without it, a standard audit of
    # a server offering any Diffie-Hellman key exchange ends with ssh-audit's DHEat rate test, 3 sockets at once opening
    # up to 38 connections in 1.5 s (ssh_audit.py:1230-1235, pinned v3.9.0): a burst, not an audit. The caller cannot
    # give or drop it (it is not in `bare`); argparse reads it before the target.
    "ssh-audit": Grammar(
        bare=frozenset({"-j"}),
        valued={"-p": int_between(1, 65535)},
        positional=target_ip,
        forced_before=SSH_AUDIT_FORCED),
    # ping: the discover stage's per-host TTL probe, the loudest call being one echo request.
    # A fragile host can take exactly that, so fragility is no reason to refuse: the stage's own
    # live-host list is the limiter. No other flag — no spacing, packet size or own TTL — and
    # no hostname: -n prints numbers, and the run resolves nothing.
    "ping": Grammar(
        bare=frozenset({"-n"}),
        valued={"-c": one_of("1"), "-W": one_of("1", "2")},
        positional=target_ip),
})


# --- probe depth (ONE-LIST #10, ruling R10-3): what may touch a fragile host ----------------
#
# A fragile host (scope.fragile) may get discovery and port listing only. `probe_depth` says which a
# call is, from a positive allowlist per tool: (bare flags, flags that take one value). A call is
# shallow only when its tool is in this table and every flag it carries is in that tool's two sets;
# any other flag (a later -sV, -sU, --script, -O, a `--flag=value` spelling) and any tool missing
# from the table is deep, so whatever the grammar grows is fail-closed here until it is listed. The
# table is written out, not derived from GRAMMARS, for exactly that reason. A non-flag token is a
# target (nmap, arp-scan, ping take their targets positionally). nmap: the connect scan and the ping
# sweep, the grammar's own -T3 and the guard's injected --max-rate/--max-hostgroup. naabu: the whole
# of today's grammar, its forced -c/-retries/-duc and the guard's -rate. arp-scan: today's grammar. ping:
# today's grammar, one echo request (the discover stage's TTL hint; the grammar already says a
# fragile host can take exactly that). ping is shallow by ruling R10-8 (pen, 23 Nov).
SHALLOW_FLAGS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "nmap": (frozenset({"-sT", "-sn", "-Pn", "-n", "-T3"}),
             frozenset({"-p", "--top-ports", "-oX", "--stats-every", "--max-retries",
                        "--max-rate", "--max-hostgroup"})),
    # -duc only switches naabu's own update-server check off: it sends nothing to a target
    "naabu": (frozenset({"-json", "-silent", "-nc", "-duc"}),
              frozenset({"-host", "-p", "-top-ports", "-o", "-s", "-c", "-retries", "-rate"})),
    "arp-scan": (frozenset({"--plain", "--quiet"}), frozenset({"-I"})),
    "ping": (frozenset({"-n"}), frozenset({"-c", "-W"})),
}


def probe_depth(tool: str, final_args: list[str]) -> str:
    """"shallow" (discovery or port listing: may touch a fragile host) or "deep" (anything else)."""
    table = SHALLOW_FLAGS.get(tool)
    if table is None:
        return "deep"
    bare, valued = table
    i = 0
    while i < len(final_args):
        token = final_args[i]
        if token in valued:
            if i + 1 >= len(final_args):
                return "deep"                 # a valued flag with no value: unreadable
            i += 2
        elif token in bare or not token.startswith("-"):
            i += 1
        else:
            return "deep"
    return "shallow"


# --- testssl mass mode (plan E): one call over a targets file the tls stage wrote itself --------
#
# testssl 3.2.5 reads `--file` one command line per line and runs each as `$0 <globals> $line`:
# the line is word-split UNQUOTED (so also glob-expanded), `#` starts a comment, a line `EOF` ends
# the file, and a first line matching `Nmap [4-8] ... scan initiated` switches to grepable-nmap
# parsing. So the file is accepted only at the run's own tls/targets.txt, as a regular file the
# engine created (no symlink, owner-only), and EVERY line is re-validated here: a strict charset
# with none of the shell's word-split or glob characters, single spaces, and the per-target
# grammar (in-scope literal IPv4 target last, documented --starttls only), with --jsonfile and
# --logfile pinned to tls/<ip>_<port>.json/.log for that line's own target. Any bad line refuses
# the whole call.

TESTSSL_MASS_FILE = ("tls", "targets.txt")
TESTSSL_MASS_MAX_WAIT = 300          # testssl's MAX_WAIT_TEST per child: today's per-target timeout
TESTSSL_MASS_MAX_LINES = 4096
TESTSSL_MASS_MAX_LINE = 512          # characters; a real line is about 160
TESTSSL_LINE_TOKEN = re.compile(r"[A-Za-z0-9._:/-]+")
TESTSSL_NMAP_FIRST_LINE = re.compile(r"Nmap [4-8]|scan initiated")


def mass_targets_path(ctx: Ctx) -> Path:
    """The only --file testssl-mass accepts: <run>/tls/targets.txt."""
    return ctx.run_dir.resolve().joinpath(*TESTSSL_MASS_FILE)


def mass_line_outputs(target: str, ctx: Ctx) -> tuple[str, str]:
    """The --jsonfile and --logfile a line for this ip:port must carry (absolute, resolved)."""
    ip, _, port = target.partition(":")
    tls_dir = mass_targets_path(ctx).parent
    return str(tls_dir / f"{ip}_{port}.json"), str(tls_dir / f"{ip}_{port}.log")


TESTSSL_MASS_CHECKS = ("--protocols", "--vulnerable")
TESTSSL_CERT_READ = "--server-defaults"      # SPEC 353-S2: the certificate read, after the checks in the line
# (its place in the argv only: testssl runs server defaults BEFORE --vulnerable, lets_roll)


def mass_line(target: str, starttls: str | None, ctx: Ctx, certread: bool = False) -> str:
    """The canonical line for a target: what the tls stage writes and all this accepts. Two forms
    only: today's, and (certread) today's with --server-defaults after the checks (in the line;
    testssl runs it before --vulnerable). No line carries --nodns: the parent's forced `--nodns min`
    reaches every child."""
    jsonfile, logfile = mass_line_outputs(target, ctx)
    mid = ["--starttls", starttls] if starttls else []
    read = [TESTSSL_CERT_READ] if certread else []
    return " ".join(["--jsonfile", jsonfile, "--logfile", logfile, *mid, *TESTSSL_MASS_CHECKS,
                     *read, target])


def vet_testssl_line(line: str, ctx: Ctx, first: bool = False) -> str:
    """One targets-file line; returns its ip:port target or raises Refused."""
    if first and TESTSSL_NMAP_FIRST_LINE.search(line):
        raise Refused("targets file: first line would switch testssl to nmap-file parsing")
    if not line:
        raise Refused("targets file: empty line")
    if line == "EOF" or "#" in line:
        raise Refused("targets file: EOF or comment line")
    if len(line) > TESTSSL_MASS_MAX_LINE:
        raise Refused("targets file: line too long")
    tokens = line.split(" ")
    if any(not TESTSSL_LINE_TOKEN.fullmatch(t) for t in tokens):
        raise Refused(f"targets file: line {line[:80]!r} has a character outside [A-Za-z0-9._:/-]"
                      " or a doubled, leading or trailing space")
    _, targets = TESTSSL_LINE.vet(tokens, ctx)     # scope, outputs in the run, documented starttls
    starttls = tokens[tokens.index("--starttls") + 1] if "--starttls" in tokens else None
    certread = TESTSSL_CERT_READ in tokens        # exact equality below: once, in its one place
    if line != mass_line(targets[0], starttls, ctx, certread=certread):
        raise Refused(f"targets file: line for {targets[0]} is not the canonical "
                      "--jsonfile tls/<ip>_<port>.json --logfile tls/<ip>_<port>.log "
                      "[--starttls p] --protocols --vulnerable [--server-defaults] <ip>:<port>")
    return targets[0]


def read_testssl_targets(value: str, ctx: Ctx) -> tuple[bytes, list[str]]:
    """The --file value: exactly the run's tls/targets.txt, a regular owner-only file reached
    without a symlink. Returns its bytes and the line targets (every line re-validated)."""
    expected = mass_targets_path(ctx)
    if value != str(expected):
        raise Refused(f"--file must be exactly {expected}")
    run_root = ctx.run_dir.resolve()
    tls_dir = expected.parent
    try:
        dst = os.lstat(tls_dir)
    except OSError:
        raise Refused("targets file: tls/ is missing") from None
    if not stat.S_ISDIR(dst.st_mode) or tls_dir.resolve() != run_root / TESTSSL_MASS_FILE[0]:
        raise Refused("targets file: tls/ must be a real directory in the run folder")
    try:
        fd = os.open(expected, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise Refused("targets file: missing, or a symlink") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("targets file: not a regular file")
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise Refused("targets file: must be owned by the engine and mode 0600")
        cap = TESTSSL_MASS_MAX_LINES * (TESTSSL_MASS_MAX_LINE + 1)
        data = os.read(fd, cap + 1)
    finally:
        os.close(fd)
    if len(data) > cap:
        raise InputRefused("targets file: too large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("targets file: not plain ASCII") from None
    if not text.endswith("\n") or "\r" in text or "\x00" in text or "\t" in text:
        raise Refused("targets file: one LF-terminated line per target, no CR, tab or NUL")
    lines = text[:-1].split("\n")
    if len(lines) > TESTSSL_MASS_MAX_LINES:
        raise InputRefused("targets file: too many lines")
    targets = [vet_testssl_line(line, ctx, first=(i == 0)) for i, line in enumerate(lines)]
    if len(set(targets)) != len(targets):
        raise Refused("targets file: a target appears twice")
    return data, targets


# The reader is a script, not a binary: the guard execs it under the interpreter
# tools.find_impacket_python found, and `forced_before` puts this path first so every caller does
# not have to (and `lead` would make the stage's own calls refuse without it).
WINREG_INV_SCRIPT = Path(__file__).parent / "readers" / "winreg_inv.py"


@dataclass(frozen=True)
class CredGrammar(Grammar):
    """`winreg-inv`: the reader's call must carry everything its command line needs — --user,
    --password-env (the ONE variable name; the value never rides argv), --timeout and --out — and
    exactly one --target. A missing one would be a call the reader's own CLI refuses inside the
    guard's log, after the guard already decided the call was fine."""

    required: tuple[str, ...] = ("--user", "--password-env", "--timeout", "--out")

    def vet(self, args: list[str], ctx: Ctx) -> tuple[list[str], list[str]]:
        args = list(args)
        for flag in self.required:
            if args.count(flag) != 1:
                raise Refused(f"{flag} is required, once")
        if args.count("--target") != 1:
            raise Refused("--target is required, once")
        final, targets = super().vet(args, ctx)
        # nit 7: the reader holds the password, so the only file it may write is its own object
        # for its one target — never run.json, ports.json or another host's file
        own = (ctx.run_dir / "winreg" / f"{targets[0]}.json").resolve()
        if Path(final[final.index("--out") + 1]) != own:
            raise Refused(f"--out must be winreg/{targets[0]}.json, the reader's own object for "
                          "its target")
        return final, targets


GRAMMARS["winreg-inv"] = CredGrammar(
    forced_before=(str(WINREG_INV_SCRIPT),),
    valued={"--target": cred_target, "--user": cred_user, "--domain": cred_domain,
            "--password-env": one_of("SCAN_WINREG_PASSWORD"), "--timeout": int_between(10, 300),
            "--out": out_path},
    target_flags=frozenset({"--target"}),
    required_any=frozenset({"--target"}))


@dataclass(frozen=True)
class MassTestsslGrammar(Grammar):
    """`--quiet --file <run>/tls/targets.txt --mode parallel`, each flag exactly once, nothing
    else. The audit's targets are the file's line targets, not the file name."""

    def vet(self, args: list[str], ctx: Ctx) -> tuple[list[str], list[str]]:
        args = list(args)
        for flag in ("--file", "--mode"):
            if args.count(flag) != 1:
                raise Refused(f"{flag} is required, once")
        if args.count("--quiet") > 1:
            raise Refused("--quiet may be given once")
        final, _ = super().vet(args, ctx)
        _, targets = read_testssl_targets(final[final.index("--file") + 1], ctx)
        return final, targets


def _testssl_targets_file(value: str, ctx: Ctx) -> str:
    # the path only; MassTestsslGrammar.vet then reads and re-validates the file once
    if value != str(mass_targets_path(ctx)):
        raise Refused(f"--file must be exactly {mass_targets_path(ctx)}")
    return value


# The per-line grammar: the per-target testssl grammar (untouched) plus --logfile, which the reviewer
# asked for so each target keeps its own tls/<ip>_<port>.log; no forced globals and no --ip pin
# default (they are on the parent's command line once, and testssl hands them to every child).
TESTSSL_LINE = replace(GRAMMARS["testssl"],
                       valued={**GRAMMARS["testssl"].valued, "--logfile": out_path},
                       forced_before=(), defaults_before=())

GRAMMARS["testssl-mass"] = MassTestsslGrammar(
    bare=frozenset({"--quiet"}),
    valued={"--file": _testssl_targets_file, "--mode": one_of("parallel")},
    target_flags=frozenset({"--file"}),
    # the pin testssl no longer carries in forced_before: a mass file has no names in it (a
    # NAME:PORT line is refused), so the call still says --ip one; the testssl forced options
    # (--nodns min included, SPEC 353-S2 v2) are the parent's, and every child inherits them
    forced_before=(*GRAMMARS["testssl"].forced_before, "--ip", "one"))


# --- the SIEM's ssh call (GUARD-W): the Wazuh manager, read over ssh -------------------------------
#
# Not a scan tool, so not in GRAMMARS: its destination is the site's configured siem.host, not an
# in-scope target, and it never goes through `Guard.call` (it needs the script on stdin, the
# SSH_ASKPASS environment and its output back; scanengine/wazuh.py runs it). The guard vets and
# audits it all the same (`Guard.vet_siem`), with this grammar: the caller gives the destination and
# the script's own arguments, nothing else, and every ssh option is forced here.
#
# The options are exactly the ones scanengine/wazuh.py has always passed. Pinning
# (StrictHostKeyChecking=accept-new) and the `sudo` are decision D-11 and are not changed by this
# grammar; it only makes them values no caller can supply, drop or add to.
SIEM_SSH_OPTIONS = ("-q", "-o", "StrictHostKeyChecking=accept-new",
                    "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
                    "-o", "NumberOfPasswordPrompts=1")
# the script comes on stdin; only read-only scripts are sent. -I (NEXT 432 O1): isolated, so the ssh user's cwd is not
# on sys.path (a json.py planted there ran as root under `python3 -`), and no user site or PYTHON* variable is read
SIEM_REMOTE = "sudo python3 -I -"


def vet_siem_ssh(args: list[str], siem_host: str | None) -> tuple[list[str], list[str]]:
    """`[destination, *script_args]` → (the ssh argv after `ssh`, [destination]).

    The destination must be exactly the site's configured siem.host (a site with none refuses every
    call), and never option-shaped even then: site.py refuses such a host at load (M1) and this is
    the second wall. A script argument is what AGENTS_PY / ALERTS_PY take — a UTC stamp, an address —
    so one that starts with '-' or carries a control character is refused rather than relied on to
    be harmless. The remote command is the fixed `sudo python3 -I -` plus each argument shell-quoted,
    built here and never taken from the caller; `--` ends ssh's options right before the host."""
    args = list(args)
    if not args:
        raise Refused("siem-ssh: the call must name the site's siem.host as its destination")
    host, script_args = args[0], args[1:]
    if siem_host is None:
        raise Refused("siem-ssh: this site has no siem.host in site.yml, so no ssh call is allowed")
    if host != siem_host:
        raise Refused(f"siem-ssh: destination {host!r} is not the site's siem.host {siem_host!r}")
    if host.startswith("-"):
        raise Refused(f"siem-ssh: siem.host {host!r} must not start with '-'")
    for value in script_args:
        if value.startswith("-"):
            raise Refused(f"siem-ssh: script argument {value!r} must not start with '-'")
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
            raise Refused(f"siem-ssh: script argument {value!r} must not hold a control character")
    remote = SIEM_REMOTE + " " + " ".join(shlex.quote(a) for a in script_args)
    return [*SIEM_SSH_OPTIONS, "--", host, remote], [host]
