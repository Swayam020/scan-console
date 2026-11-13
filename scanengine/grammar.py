"""Allow-only argument grammars, one per tool.

A call is accepted only if every token is explained by the tool's grammar. Targets must be
literal in-scope IPv4 (scope.allow minus scope.deny); output paths must resolve inside the run
folder; rate and concurrency flags are forced by the grammar or the guard and can never be
supplied by a caller. Adding a flag means adding it here, with a test.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from scanengine.scope import Scope


class Refused(Exception):
    """The guard refused a call; str(exc) says why."""


@dataclass(frozen=True)
class Ctx:
    scope: Scope
    run_dir: Path
    templates_dir: Path


Validator = Callable[[str, Ctx], str]


def target_ip(value: str, ctx: Ctx) -> str:
    if not ctx.scope.allows(value):
        raise Refused(f"target {value!r} is not an in-scope literal IPv4")
    return value


def target_ip_list(value: str, ctx: Ctx) -> str:
    for part in value.split(","):
        target_ip(part, ctx)
    return value


def target_url(value: str, ctx: Ctx) -> str:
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
    host = parts.hostname or ""
    if parts.netloc != (host if port is None else f"{host}:{port}"):
        raise Refused(f"target {value!r} host part is not a plain IPv4")
    target_ip(host, ctx)
    return value


def target_hostport(value: str, ctx: Ctx) -> str:
    host, sep, port = value.partition(":")
    if sep and not (port.isdigit() and 1 <= int(port) <= 65535):
        raise Refused(f"target {value!r} has an invalid port")
    target_ip(host, ctx)
    return value


def out_path(value: str, ctx: Ctx) -> str:
    root = ctx.run_dir.resolve()
    path = Path(value)
    resolved = (path if path.is_absolute() else root / path).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise Refused(f"output {value!r} must be a file inside the run folder")
    return str(resolved)


def template(value: str, ctx: Ctx) -> str:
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
    # (flag, value) pairs the guard appends when the caller did not give that flag; a valued flag
    # here may appear at most once, so a caller can lower the default but never stack a second one
    defaults: tuple[tuple[str, str], ...] = ()
    # forced tokens the guard puts straight after the lead, before the caller's: for a tool that
    # stops parsing options at its target (testssl.sh: "URI comes last")
    forced_before: tuple[str, ...] = ()
    single_target_last: bool = False             # exactly one positional target, the final token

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
                if token in seen and token in dict(self.defaults):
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
        for flag, value in self.defaults:
            if flag not in seen:
                out += [flag, value]
        return out + list(self.forced), targets


NUCLEI_EXCLUDED_TAGS = "intrusive,dos,fuzz,fuzzing,default-login,rce,sqli,oast,headless"

# testssl --starttls protocols we allow: the documented values we chose to support
# (testssl also documents lmtp, xmpp-server, telnet, nntp, sieve, irc — those are refused).
TESTSSL_STARTTLS = ("ldap", "smtp", "imap", "pop3", "ftp", "xmpp", "postgres", "mysql")

GRAMMARS: dict[str, Grammar] = {
    "nmap": Grammar(
        bare=frozenset({"-sT", "-sS", "-sU", "-sV", "-sn", "-Pn", "-n"}),
        valued={"-p": port_list, "--top-ports": int_between(1, 1000), "-oX": out_path,
                "--script": one_of("default"), "--stats-every": one_of("10s", "30s"),
                "--max-retries": int_between(0, 2), "--dns-servers": target_ip},
        positional=target_ip,
        forced=("-T3",)),
    "nuclei": Grammar(
        bare=frozenset({"-as", "-stats", "-sj", "-silent", "-nc"}),
        valued={"-u": target_url, "-t": template, "-jle": out_path, "-si": int_between(5, 60)},
        target_flags=frozenset({"-u"}),
        required_any=frozenset({"-t", "-as"}),
        # -rl/-c are not in the grammar: the guard injects the run's capped limits.
        # Callers can never pass them. -per-host-rate-limit is also refused: in nuclei
        # v3.11.1 it makes the global rate limit unlimited, and there is no numeric
        # per-host cap flag.
        forced=("-etags", NUCLEI_EXCLUDED_TAGS, "-ni", "-duc")),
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
        forced=("-rate", "300", "-c", "25", "-retries", "1")),
    "httpx": Grammar(
        bare=frozenset({"-json", "-silent", "-nc", "-title", "-tech-detect", "-status-code",
                        "-tls-grab", "-web-server", "-irh"}),
        # -irh (incremental web Q1, 13 Nov): bare; adds the response headers httpx already received
        # to its own JSON row ("header" object), so the fingerprint can drop volatile ones (Date).
        # No value, no target, no path; it sends no extra request. Not -irr (raw request/response).
        # -hash sha256 (incremental web, 13 Nov): httpx hashes the body it already received and
        # writes hash.body_sha256; it sends no extra request. sha256 only: no other algorithm,
        # no comma list.
        valued={"-u": target_url, "-o": out_path, "-hash": one_of("sha256")},
        target_flags=frozenset({"-u"}),
        forced=("-rl", "50", "-t", "10")),
    # NetExec: unauthenticated SMB fingerprint only. No -u/-p/-H, no modules, no actions.
    # Threads: nxc's own default is 256 concurrent hosts; at most 32, 16 unless the caller says.
    "nxc": Grammar(lead=("smb",), valued={"-t": int_between(1, 32)}, positional=target_ip,
                   defaults=(("-t", "16"),)),
    # testssl.sh: one ip:port per call (one host at a time), protocol and vulnerability checks
    # only. Its own options must precede the target, so the guard's go first.
    "testssl": Grammar(
        bare=frozenset({"--quiet", "--protocols", "--vulnerable"}),
        valued={"--jsonfile": out_path, "--starttls": one_of(*TESTSSL_STARTTLS)},
        positional=target_hostport,
        forced_before=("--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout", "10",
                       "--ip", "one"),
        single_target_last=True),
    "ssh-audit": Grammar(
        bare=frozenset({"-j"}),
        valued={"-p": int_between(1, 65535)},
        positional=target_ip),
})
