"""Allow-only argument grammars, one per tool.

A call is accepted only if every token is explained by the tool's grammar. Targets must be
literal in-scope IPv4 (scope.allow minus scope.deny); output paths must resolve inside the run
folder; rate and concurrency flags are forced by the grammar or the guard and can never be
supplied by a caller. Adding a flag means adding it here, with a test.
"""
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace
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


# a port as a stage writes it: plain ASCII digits, so a stray "٣" or "²" is a refusal and never a
# ValueError out of int() (a stage crash reported as `failed: ValueError: …`, not an audited refusal)
ASCII_PORT = re.compile(r"[0-9]{1,5}")


def _port_ok(port: str) -> bool:
    return ASCII_PORT.fullmatch(port) is not None and 1 <= int(port) <= 65535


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
    if port is not None and not 1 <= port <= 65535:      # 0 is inside urlsplit's range, not a port
        raise Refused(f"target {value!r} has an invalid port")
    host = parts.hostname or ""
    if parts.netloc != (host if port is None else f"{host}:{port}"):
        raise Refused(f"target {value!r} host part is not a plain IPv4")
    target_ip(host, ctx)
    return value


def target_hostport(value: str, ctx: Ctx) -> str:
    host, sep, port = value.partition(":")
    if sep and not _port_ok(port):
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
        # connect scanning only: -sS/-sU (SYN, UDP) were dropped 14 Nov as unused — no stage passes
        # them, and either would need its own rate ceiling (spec §5 planned -sU for the `full`
        # profile; still unimplemented). --dns-servers went with them: every stage passes -n, so
        # nmap never resolves and a resolver address would have meant nothing.
        bare=frozenset({"-sT", "-sV", "-sn", "-Pn", "-n"}),
        valued={"-p": port_list, "--top-ports": int_between(1, 1000), "-oX": out_path,
                "--script": one_of("default"), "--stats-every": one_of("10s", "30s"),
                "--max-retries": int_between(0, 2)},
        positional=target_ip,
        forced=("-T3",)),
    "nuclei": Grammar(
        bare=frozenset({"-as", "-stats", "-sj", "-silent", "-nc"}),
        valued={"-u": target_url, "-t": template, "-jle": out_path, "-si": int_between(5, 60)},
        # one -u per candidate URL and one -t per template: the web stage's whole pass is one call
        repeatable=frozenset({"-u", "-t"}),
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
        # -rate is not here either: the guard injects the run's port_rate (intensity), never above
        # the product ceiling, so a fragile network can be calmer than 300 pps. Callers can't pass
        # it (an unknown flag), and the guard refuses the call if a copy ever appears.
        forced=("-c", "25", "-retries", "1")),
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
        repeatable=frozenset({"-u"}),                    # one -u per candidate URL, one call
        # -rl/-t are not here either: like nuclei's, the guard injects them from the run's
        # intensity, capped by HTTPX_RPS_MAX / HTTPX_THREADS_MAX. A caller can pass neither.
        target_flags=frozenset({"-u"})),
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
    # ping: the discover stage's per-host TTL probe, the loudest call being one echo request.
    # A fragile host can take exactly that, so fragility is no reason to refuse: the stage's own
    # live-host list is the limiter. No other flag — no spacing, packet size or own TTL — and
    # no hostname: -n prints numbers, and the run resolves nothing.
    "ping": Grammar(
        bare=frozenset({"-n"}),
        valued={"-c": one_of("1"), "-W": one_of("1", "2")},
        positional=target_ip),
})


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


def mass_line(target: str, starttls: str | None, ctx: Ctx) -> str:
    """The one canonical line for a target: what the tls stage writes and all this accepts."""
    jsonfile, logfile = mass_line_outputs(target, ctx)
    mid = ["--starttls", starttls] if starttls else []
    return " ".join(["--jsonfile", jsonfile, "--logfile", logfile, *mid, *TESTSSL_MASS_CHECKS,
                     target])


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
    if line != mass_line(targets[0], starttls, ctx):
        raise Refused(f"targets file: line for {targets[0]} is not the canonical "
                      "--jsonfile tls/<ip>_<port>.json --logfile tls/<ip>_<port>.log "
                      "[--starttls p] --protocols --vulnerable <ip>:<port>")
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
        raise Refused("targets file: too large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("targets file: not plain ASCII") from None
    if not text.endswith("\n") or "\r" in text or "\x00" in text or "\t" in text:
        raise Refused("targets file: one LF-terminated line per target, no CR, tab or NUL")
    lines = text[:-1].split("\n")
    if len(lines) > TESTSSL_MASS_MAX_LINES:
        raise Refused("targets file: too many lines")
    targets = [vet_testssl_line(line, ctx, first=(i == 0)) for i, line in enumerate(lines)]
    if len(set(targets)) != len(targets):
        raise Refused("targets file: a target appears twice")
    return data, targets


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
# asked for so each target keeps its own tls/<ip>_<port>.log; no forced globals (they are on the
# parent's command line once, and testssl hands them to every child).
TESTSSL_LINE = replace(GRAMMARS["testssl"],
                       valued={**GRAMMARS["testssl"].valued, "--logfile": out_path},
                       forced_before=())

GRAMMARS["testssl-mass"] = MassTestsslGrammar(
    bare=frozenset({"--quiet"}),
    valued={"--file": _testssl_targets_file, "--mode": one_of("parallel")},
    target_flags=frozenset({"--file"}),
    forced_before=GRAMMARS["testssl"].forced_before)
