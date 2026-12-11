"""tls: protocol and vulnerability checks with testssl.sh, one ip:port at a time (spec §5).

Targets: non-fragile ports versions marked as TLS (ssl-cert script, https/ssl* service), STARTTLS
services, or httpx reached over https. `--protocols --vulnerable`, not the default check set: that
took ~4x as long (160 s vs 42 s per target, 13 Nov) for cipher, client-simulation and header rows
the parser discards anyway. SPEC 353-S2: a target the scan holds no whole certificate for (no
versions.json cert with a readable end date and a key certs can judge, certs.cert_read) also gets
`--server-defaults`, the certificate read, placed after the checks in the argv: never a name target,
never a `--starttls mysql` or xmpp one, never an address outside scope or fragile (cert_plan), and
never on the retry of a timed-out target. testssl itself RUNS the read before --vulnerable (lets_roll:
server defaults, then vulnerabilities), so a read that stalls spends the target's time first; that is
why a timed-out read target, on either path, gets one retry without it. Every testssl call carries the
guard's forced `--nodns min`, so testssl makes no PTR or CAA lookup; for the same reason an xmpp
address target is skipped (XMPP_NEEDS_NAME: testssl would send its PTR placeholder as the XMPP domain).
The cert read only toggles a flag on a target built here: no host, no port and no call is added.

testssl exits non-zero for findings too; its real errors are the ERR_* codes 244–255 (and
ERR_CHILD 242). A target is checked when rc < 240 and the JSON parses with at least one
non-scanProblem row. rc >= 240 is failed, with the ERR_* name in counts.

STARTTLS ports (e.g. LDAP 389/3268) are called with `--starttls` and a documented protocol;
implicit TLS counterparts (ldaps 636/3269, smtps, imaps, pop3s, ftps) are not. An unknown
STARTTLS service is skipped with a reason, not counted as failed. So is a MySQL port that nmap tagged `unauthorized`:
the database refused this computer, so there is no handshake to test (NEXT 327, `skip_reason`).

testssl refuses to overwrite its --jsonfile (exit 253), so a target whose file already exists is
not started. One failed target is counted; the stage fails only when every started target failed.

Parallel (plan E): with two or more targets to start and tls_parallel > 1 (today 4, scale 8, product ceiling 16),
the stage writes tls/targets.txt itself (O_EXCL, O_NOFOLLOW, 0600), one canonical line per target
(`--jsonfile tls/<ip>_<port>.json --logfile tls/<ip>_<port>.log [--starttls p] --protocols
--vulnerable <ip>:<port>`), and makes ONE guarded call, `testssl-mass --quiet --file <that path>
--mode parallel`. The guard sets MAX_PARALLEL / MAX_WAIT_TEST; its grammar re-validates every
line. Mass mode returns no per-target exit code, so each target is judged from its own JSON:
checked when usable, else failed with a `mass-mode: ...` error name. A child testssl killed at
MAX_WAIT_TEST still writes a closing `scanTime: Scan interrupted` row (its TERM trap runs the JSON
footer), so such a JSON is failed (`mass-mode: timeout`), never silently checked. testssl writes that footer on its own
early exits too (NEXT 327, `early_exit`): unless the mass log says the parent killed it, a FATAL "Can't connect" is
`mass-mode: could not connect` (still retried once) and "doesn't seem to be a TLS/SSL enabled server" is skipped with
that reason (no retry) for a STARTTLS target or a port nmap and httpx never saw TLS on, and failed with `NO_HANDSHAKE` and
its retry where they did (no SNI to an IP target); anything else stays a timeout. The sequential path reads ERR_CLUELESS
with that row the same way, without a retry. A non-empty
existing per-target log would make the child exit ERR_FCREATE, so it is pre-checked like the JSON.
tls.json and the counts keep their keys; counts gain mode, parallel and targets_file_sha256 (and, SPEC
353-S2, when a target was chosen for the cert read: certread_targets, certs_kept, certread_whole and
certread_lost; certread_basis when versions.json was missing or unreadable, certread_counts).
Targets are grouped into rounds by host (`rounds_by_host`: round k holds each host's k-th target).
Under the `today` preset the rounds are written as ONE file, round robin by host (each host's 1st
port, then each host's 2nd, ...), and one call is made, exactly main's; counts record
max_tls_ports_per_host, and a host with more TLS ports than there are hosts is named in the reason
(there that risk remains; lower tls_parallel for the site). Under `scale` each round of two or more
targets is its own mass call (a host is never twice in one call, so one device gets one testssl at a
time) and a one-target round uses the sequential path; each round's file is kept as
tls/targets-round-<k>.txt, and counts gain `rounds`. The stage submits one testssl call at a time
(a round, or one name target, never two at once): that is what keeps "at most tls_parallel testssl
targets at once" true while the guard injects MAX_PARALLEL = tls_parallel into every mass call.
One target, or tls_parallel 1, uses the sequential path above unchanged.

A target whose address is in scope only through one of the run's names (scanengine.resolve) is
tested as the NAME, with testssl's own pin before it (`--ip <address> <name>:<port>`) so the tool
connects to the address this run vetted and names the TLS after the name the run asked about. Its
files are named for the name and the address it was pinned to (`tls/<name>_<ip>_<port>`): an edge
serving two approved names is two targets, and one name pinned to two addresses is two too. A
name never joins the mass call — the file carries one --ip for the whole call, not one per line,
and four children against one CDN host is what timed out on 14 Nov — so a name target always runs
one testssl at a time. tls.json stays keyed by address, and a name's rows say so, plus (SPEC
353-S2) one top-level "certs" list, [{ip, port, cert}], of the certificates the cert read returned
(parsers.parse_testssl_cert); inventory appends them after nmap's rows.

A mass target the batch ran out of time on is retried ONCE on the sequential path, into
`<stem>.retry.json`: an answer there counts as checked and the mass error name is never recorded;
a second no-answer keeps it. counts gain `retried` and `recovered`, only when non-zero, and
`failed` is the post-retry number. A target that timed out on the sequential path is not retried:
it already had a testssl to itself; it is failed under the error name `timeout`. The one exception
(353-S2 r1): a sequential call that carried the cert read gets the same one retry without it, counted
in the same `retried` and `recovered`.
"""
import hashlib
import json
import math
import os
import re
import subprocess
import time
from pathlib import Path

from scanengine import certs
from scanengine.grammar import (TESTSSL_CERT_READ, TESTSSL_LINE_TOKEN, TESTSSL_MASS_MAX_LINE,
                                TESTSSL_MASS_MAX_WAIT, TESTSSL_STARTTLS, Ctx, mass_line, mass_targets_path)
from scanengine.guard import QuietRefused
from scanengine.parsers import parse_httpx, parse_testssl, parse_testssl_cert, read_testssl_json
from scanengine.scope import ip_key
from scanengine.stages import (QUIET, RECALL_FLOOR, StageContext, StageResult, confirmed_only,
                              no_time_rows, note_not_checked, quiet_snapshot, recall_items,
                              recall_left, recall_timeout, second_refusal_rows, unusable_reason,
                              usable, without_quiet)

CHECKS = ("--protocols", "--vulnerable")
TARGET_TIMEOUT = 300        # seconds per target; the guard kills the group past it
TARGET_TIMED_OUT = "timeout"    # error name of a sequential call the guard killed at TARGET_TIMEOUT (353-S2 r1 SFH 2)

# testssl.sh:75-86 plus ERR_CHILD (242). Cutoff is 240: rc >= 240 is a real error.
TESTSSL_ERR = {
    255: "ERR_BASH",
    254: "ERR_CMDLINE",
    253: "ERR_FCREATE",
    252: "ERR_FNAMEPARSE",
    251: "ERR_NOSUPPORT",
    250: "ERR_OSSLBIN",
    249: "ERR_DNSBIN",
    248: "ERR_OTHERCLIENT",
    247: "ERR_DNSLOOKUP",
    246: "ERR_CONNECT",
    245: "ERR_CLUELESS",
    244: "ERR_RESOURCE",
    242: "ERR_CHILD",
}

# nmap service name -> a documented --starttls protocol (only values the grammar allows)
STARTTLS_BY_SERVICE = {
    "ldap": "ldap",
    "smtp": "smtp",
    "submission": "smtp",
    "imap": "imap",
    "imap2": "imap",
    "pop3": "pop3",
    "ftp": "ftp",
    "xmpp": "xmpp",
    "jabber": "xmpp",
    "xmpp-client": "xmpp",
    "postgresql": "postgres",
    "postgres": "postgres",
    "mysql": "mysql",
}

# STARTTLS-style services testssl documents but that are not in the allowed grammar list
UNSUPPORTED_STARTTLS = frozenset({
    "lmtp", "nntp", "sieve", "telnet", "irc", "xmpp-server",
})

# Implicit-TLS counterparts of the STARTTLS services: never pass --starttls
IMPLICIT_TLS_PORTS = frozenset({636, 3269, 465, 993, 995, 990})
IMPLICIT_TLS_SERVICES = frozenset({"ldaps", "smtps", "imaps", "pop3s", "ftps", "https"})


def testssl_err_name(rc: int) -> str:
    return TESTSSL_ERR.get(rc, f"ERR_{rc}")


def _service_name(service: str) -> str:
    return (service or "").split("/")[-1].lower()


def _is_tunneled(service: str) -> bool:
    s = (service or "").lower()
    return s.startswith("ssl/") or s.startswith("tls/")


def classify_tls(service: str, port: int) -> str:
    """'starttls', 'skip' (unknown STARTTLS service), or 'implicit'."""
    if port in IMPLICIT_TLS_PORTS or _is_tunneled(service):
        return "implicit"
    name = _service_name(service)
    if name in IMPLICIT_TLS_SERVICES:
        return "implicit"
    if name in STARTTLS_BY_SERVICE:
        return "starttls"
    if name in UNSUPPORTED_STARTTLS:
        return "skip"
    return "implicit"


def starttls_protocol(service: str, port: int) -> str | None:
    """The --starttls value to pass, or None when the port is implicit TLS or must be skipped."""
    if classify_tls(service, port) != "starttls":
        return None
    proto = STARTTLS_BY_SERVICE[_service_name(service)]
    if proto not in TESTSSL_STARTTLS:
        return None
    return proto


# NEXT 327: nmap's own tag for a MySQL/MariaDB server that answered "Host ... is not allowed to connect" in place of its
# greeting (nmap-service-probes `i/unauthorized/`; parsers._port joins product, version and extrainfo, so it is the last word
# of versions.json "product"). That server sends an error packet, never a handshake, so `--starttls mysql` has nothing to
# test (1 Dec office run: "doesn't seem to be a TLS/SSL enabled server", read as a timeout and retried). Such a target is
# skipped before any call: the rule only ever removes a call.
REFUSED_TAG = "unauthorized"
DB_REFUSED = "the database refused this computer; TLS not checked"


def refused_databases(ctx: StageContext) -> frozenset[tuple[str, int]]:
    """(ip, port) of each STARTTLS mysql port whose versions.json record ends in nmap's `unauthorized` tag. Empty when
    versions.json is missing or unreadable (then every target is called as before)."""
    try:
        data = json.loads((ctx.run_dir / "versions.json").read_text())
    except (OSError, ValueError):
        return frozenset()
    out = set()
    for ip, host in (data.items() if isinstance(data, dict) else ()):
        for p in (host.get("ports") if isinstance(host, dict) else None) or []:
            if not isinstance(p, dict):
                continue
            product, port, service = p.get("product"), p.get("port"), p.get("service")
            if (isinstance(product, str) and product.split()[-1:] == [REFUSED_TAG] and isinstance(port, int)
                    and isinstance(service, str) and starttls_protocol(service, port) == "mysql"):
                out.add((ip, port))
    return frozenset(out)


# 353-S2 r1 (SR 1, PEN Q 353-6): `--starttls xmpp` needs the XMPP domain. testssl takes it from the PTR name when the target is
# an IPv4 address (testssl.sh:23115-23127), and the guard's forced `--nodns min` sets that "name" to the text "(instructed to
# minimize DNS queries)", so the handshake always fails and would read as "did not offer TLS"; an IPv6 address is sent as the
# domain itself. A name target carries the name. So an xmpp address target is skipped before any call, with this reason.
XMPP_NEEDS_NAME = "not checked: XMPP STARTTLS needs the server's domain name"


def skip_reason(target, refused: frozenset[tuple[str, int]]) -> str | None:
    """Why `target` (ip, port, service, name) gets no testssl call, or None when it is called. The one rule both the stage
    (_plan) and the estimate (pipeline._exact_inputs) read."""
    ip, port, service, name = target
    if classify_tls(service, port) == "skip":
        return f"{ip}:{port} unknown STARTTLS service {service}"
    if (ip, port) in refused:                       # refused_databases holds STARTTLS mysql ports only
        return f"{ip}:{port} {DB_REFUSED}"
    if name is None and starttls_protocol(service, port) == "xmpp":
        return f"{ip}:{port} {XMPP_NEEDS_NAME}"
    return None


# SPEC 353-S2: the --starttls values a cert read may ride (None = implicit TLS). Allow-only: mysql is absent (each handshake
# testssl aborts counts toward the server's max_connect_errors, and a read is ~15-25 handshakes); xmpp is absent (r1 SR 1: an
# xmpp address target is never called, XMPP_NEEDS_NAME, and a name target never reads).
CERT_READ_STARTTLS = frozenset({None, "ldap", "smtp", "imap", "pop3", "ftp", "postgres"})
CERTS_KEY = "certs"          # tls.json's one key that is not an address: the cert reads' certificates


def held_certs(run_dir: Path) -> frozenset[tuple[str, int]] | None:
    """(ip, port) of each versions.json port whose nmap certificate certs holds whole (certs.cert_read). Empty when there is
    no versions.json (no nmap certificate anywhere); None when it cannot be parsed, so nothing is read (fail closed)."""
    path = run_dir / "versions.json"
    if not path.exists():
        return frozenset()
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    out = set()
    for ip, host in data.items():
        ports = host.get("ports") if isinstance(host, dict) else None
        for p in ports if isinstance(ports, list) else []:
            if isinstance(p, dict) and type(p.get("port")) is int and certs.cert_read(p.get("cert")):
                out.add((ip, p["port"]))
    return frozenset(out)


BASIS_NO_VERSIONS = "no versions.json"
BASIS_UNREADABLE = "versions.json unreadable"


def cert_plan(ctx: StageContext, start) -> tuple[frozenset[tuple[str, int]], str | None]:
    """SPEC 353-S2: (the (ip, port) of the planned targets `start` ((ip, port, proto, name)) that get --server-defaults, the
    basis). Only a target that is the address itself, in this run's scope and not fragile, with an allowed --starttls (or
    none), on a port the scan holds no whole certificate for. A subset of `start`: it never adds a target. The basis (r1
    SFH 4/8, counts `certread_basis`) is None when versions.json was read; BASIS_NO_VERSIONS when there is none (no nmap
    certificate anywhere: every eligible target is read); BASIS_UNREADABLE when it cannot be parsed (nothing is read)."""
    if not (ctx.run_dir / "versions.json").exists():
        held, basis = frozenset(), BASIS_NO_VERSIONS
    else:
        held = held_certs(ctx.run_dir)
        basis = BASIS_UNREADABLE if held is None else None
    if held is None:
        return frozenset(), basis
    return frozenset((ip, port) for ip, port, proto, name in start
                     if name is None and proto in CERT_READ_STARTTLS and ctx.scope.allows(ip)
                     and not ctx.scope.is_fragile(ip) and (ip, port) not in held), basis


def cert_reads(ctx: StageContext, start) -> frozenset[tuple[str, int]]:
    """cert_plan's targets alone."""
    return cert_plan(ctx, start)[0]


def certread_counts(counts: dict, reads: frozenset, basis: str | None) -> None:
    """r1 SFH 3, 4/8: what the cert reads chose and what came back, into the stage counts. certread_targets: chosen (Q
    353-3); certs_kept: certificates that landed in tls.json "certs"; certread_whole: those certs holds whole
    (certs.cert_read); certread_lost: chosen with no certificate back (failed, timed out, retried without the read, quiet,
    or no hostCert#1 rows). certread_basis: why the choice was not made from a readable versions.json. Nothing when no target
    was chosen and the basis is normal."""
    kept = counts.pop("certs_kept", 0)
    whole = counts.pop("certread_whole", 0)
    if reads:
        counts |= {"certread_targets": len(reads), "certs_kept": kept, "certread_whole": whole,
                   "certread_lost": len(reads) - kept}
    if basis is not None:
        counts["certread_basis"] = basis


def _reads(target, reads: frozenset) -> bool:
    """This planned target's call carries the cert read (never a name's)."""
    return target[3] is None and (target[0], target[1]) in reads


def _tls_evidence(p: dict) -> bool:
    """nmap saw TLS on this versions.json port: its ssl-cert script read a certificate, or it named the service https or
    ssl... (a bare `ssl` is nmap's name for a TLS server that sent a fatal alert, e.g. one that needs SNI; parsers._port
    keeps only the name, never the ssl/ tunnel prefix). The one test targets() and seen_as_tls both read."""
    svc = p.get("service", "")
    return "ssl-cert" in p.get("scripts", {}) or "https" in svc or svc.startswith("ssl")


def _is_tls(p: dict) -> bool:
    svc = p.get("service", "")
    kind = classify_tls(svc, p.get("port") or 0)
    if kind in ("starttls", "skip"):
        return True
    return _tls_evidence(p)


def usable_testssl_json(path: Path) -> bool:
    """True when the JSON parses as a list with at least one non-scanProblem row."""
    data = read_testssl_json(path)
    if not isinstance(data, list):
        return False
    return any(isinstance(row, dict) and row.get("id") not in (None, "scanProblem")
               for row in data)


def _tls_names(ctx: StageContext, ip: str) -> tuple[str | None, ...]:
    """The names to test this address's TLS ports under: one per name when the address is in scope
    only because a name resolved to it — the certificate and the protocol set are the name's, so an
    edge serving two approved names is two targets — and `(None,)`, today's bare-address target,
    for an address the site owns outright, which a name the run also resolved does not follow."""
    return ctx.scope.name_addresses.names_for(ip) if ctx.scope.via_name_only(ip) else (None,)


def targets(ctx: StageContext) -> list[tuple[str, int, str, str | None]] | None:
    """Sorted (ip, port, service, name) quadruples, `name` None for a target that is the address
    itself; None when neither versions.json nor httpx.json exists, which means TLS ports are
    unknown (not that there are none)."""
    vpath, hpath = ctx.run_dir / "versions.json", ctx.run_dir / "httpx.json"
    if not vpath.exists() and not hpath.exists():
        return None
    # one target per (ip, port, name), whatever each source calls the service: nmap may say `http`
    # (with an ssl-cert script) where httpx says `https` for the same port, and two entries for one
    # ip:port write one testssl line twice, which the guard refuses (20 Nov office run). The first
    # source's service wins: versions.json's nmap name, which is what decides a STARTTLS protocol.
    found: dict[tuple[str, int, str | None], str] = {}
    if vpath.exists():
        for ip, v in json.loads(vpath.read_text()).items():
            for p in v.get("ports", []):
                if _is_tls(p):
                    for nm in _tls_names(ctx, ip):
                        found.setdefault((ip, p["port"], nm), p.get("service") or "")
    # a host with open ports but no versions entry (its -sV call failed) is tested by port number
    ppath = ctx.run_dir / "ports.json"
    if vpath.exists() and ppath.exists():
        have = json.loads(vpath.read_text())
        for ip, plist in confirmed_only(json.loads(ppath.read_text())).items():    # R29
            if ip in have:
                continue
            for p in plist:
                # port number alone: 443 and 8443 are found through httpx.json, which the web
                # stage now builds for this host too
                if p["port"] in IMPLICIT_TLS_PORTS:
                    for nm in _tls_names(ctx, ip):
                        found.setdefault((ip, p["port"], nm), p.get("service") or "")
    for r in parse_httpx(hpath):
        if r["scheme"] == "https":
            found.setdefault((r["ip"], r["port"], r.get("name")), "https")
    return sorted(((ip, port, svc, nm) for (ip, port, nm), svc in found.items()
                   if not ctx.scope.is_fragile(ip)),
                  key=lambda t: (ip_key(t[0]), t[1], t[3] or ""))


def _bump(errors: dict[str, int], name: str) -> None:
    errors[name] = errors.get(name, 0) + 1


MASS_UNKNOWN = "mass-mode: unknown"
MASS_TIMEOUT = "mass-mode: timeout"
MASS_SCANPROBLEM = "mass-mode: scanProblem"
# the guard's timeout on the one call (mass_timeout) fired and killed the whole group: not the same
# thing as testssl killing one child at MAX_WAIT_TEST (MASS_TIMEOUT)
MASS_BUDGET = "mass-mode: batch budget exhausted"
MASS_LOG = "tls/testssl-mass.log"


MASS_CONNECT = "mass-mode: could not connect"
NOT_TLS = "this service did not offer TLS"
# NEXT 327: testssl writes the `Scan interrupted` footer whenever it ends with SCAN_TIME 0: on a MAX_WAIT_TEST kill (its TERM
# trap) and when it exits early on its own (fatal(); "doesn't seem to be a TLS/SSL enabled server" then exit under
# --warnings batch). The parent's own words for a kill, under the killed child's command line in the mass log
# (get_next_message_testing_parallel_result): "timeout" (MAX_WAIT_TEST) and "stopped" (only from the parent's own
# cleanup(), normally the budget TERM that `budget_out` already reads first).
KILL_WORDS = frozenset({"Test timed out before it completed.", "Test was stopped before it completed."})
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_JSONFILE = re.compile(r"--jsonfile (\S+)")


def killed_in_mass_log(run_dir: Path) -> set[str] | None:
    """The --jsonfile names (basenames) of the children the testssl-mass parent says it killed, from its log: each child's
    verdict is a `====` line, its command line, then its output or one of KILL_WORDS. None when the log cannot be read or a
    kill line is not under a command line naming a --jsonfile: then no target of the batch is read as an early exit."""
    try:
        text = (run_dir / MASS_LOG).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    killed: set[str] = set()
    current, expect_cmd = None, False
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        if len(line) >= 10 and set(line) == {"="}:
            current, expect_cmd = None, True
            continue
        if expect_cmd and line:
            m = _JSONFILE.search(line)
            current, expect_cmd = (Path(m.group(1)).name if m else None), False
            continue
        if line in KILL_WORDS:
            if current is None:
                return None
            killed.add(current)
    return killed


def early_exit(path: Path, target: str, killed: set[str] | None) -> str | None:
    """How a child whose JSON has the `Scan interrupted` footer ended, by testssl's own words, in this order: None when the
    parent killed it (or the log cannot say it did not), "connect" for a FATAL scanProblem "Can't connect to '<target>'",
    "not_tls" for "<target> doesn't seem to be a TLS/SSL enabled server.", else None. None keeps today's reading: a
    timeout, retried once."""
    if killed is None or path.name in killed:
        return None
    data = read_testssl_json(path)
    rows = [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
    if any(r.get("id") == "scanProblem" and r.get("severity") == "FATAL"
           and str(r.get("finding", "")).startswith(f"Can't connect to '{target}'") for r in rows):
        return "connect"
    if any(r.get("id") == "optimal_proto" and r.get("severity") == "WARN"
           and r.get("finding") == f"{target} doesn't seem to be a TLS/SSL enabled server." for r in rows):
        return "not_tls"
    return None


# NEXT 327 r2 (pen ruling on review S1): testssl sends no SNI to an IP target, so a TLS server that wants one gives the same
# "doesn't seem to be a TLS/SSL enabled server" answer. Where nmap or httpx saw TLS on the port, that is a TLS port we could
# not test: failed, with testssl's own finding, and the mass path's one retry kept. Only a STARTTLS target, or a port with no
# TLS evidence, is skipped.
NO_HANDSHAKE = "testssl found no TLS handshake on this service"


def seen_as_tls(ctx: StageContext) -> frozenset[tuple[str, int]] | None:
    """(ip, port) where nmap or httpx saw TLS: nmap's evidence exactly as targets() reads it (_tls_evidence: an ssl-cert
    script result, a service named https or ssl...), or an https row from httpx. A missing file is no evidence (as
    targets() reads it); None when a file that is there cannot be read or versions.json is not a JSON object (SFH-9D
    ST6: evidence it cannot read is not evidence of no TLS; not_tls_is_skip reads None as seen)."""
    out: set[tuple[str, int]] = set()
    vpath = ctx.run_dir / "versions.json"
    data: object = {}
    if vpath.exists():
        try:
            data = json.loads(vpath.read_text())
        except (OSError, ValueError, RecursionError):
            return None
        if not isinstance(data, dict):
            return None
    for ip, host in (data.items() if isinstance(data, dict) else ()):
        for p in (host.get("ports") if isinstance(host, dict) else None) or []:
            if (isinstance(p, dict) and isinstance(p.get("port"), int) and isinstance(p.get("service", ""), str)
                    and isinstance(p.get("scripts", {}), dict) and _tls_evidence(p)):
                out.add((ip, p["port"]))
    try:
        rows = parse_httpx(ctx.run_dir / "httpx.json")     # a missing file is no rows (httpx wrote nothing)
    except (OSError, ValueError):
        return None
    out.update((r["ip"], r["port"]) for r in rows if r.get("scheme") == "https")
    return frozenset(out)


def not_tls_is_skip(target, seen: frozenset[tuple[str, int]] | None) -> bool:
    """For testssl's "not a TLS server" answer: True (skipped, NOT_TLS, no retry) for a STARTTLS target or a port nmap and
    httpx never saw TLS on; False (failed, NO_HANDSHAKE) for a port they did, and for any non-STARTTLS port when the
    evidence could not be read (`seen` None, SFH-9D ST6: fail to the failed reading; no probe is added)."""
    ip, port, proto, _name = target
    return proto is not None or (seen is not None and (ip, port) not in seen)


def interrupted_testssl_json(path: Path) -> bool:
    """True when testssl's JSON footer says the scan was interrupted (killed child)."""
    data = read_testssl_json(path)
    return isinstance(data, list) and any(
        isinstance(row, dict) and row.get("id") == "scanTime"
        and "interrupted" in str(row.get("finding", "")).lower() for row in data)


def _has_scanproblem(path: Path) -> bool:
    data = read_testssl_json(path)
    return isinstance(data, list) and any(
        isinstance(row, dict) and row.get("id") == "scanProblem" for row in data)


def answered_testssl_json(path: Path) -> bool:
    """A testssl JSON that is an answer: it has a real row and no `Scan interrupted` footer. The
    retry asks it of its own file, where the mass pass's timeout row is not there to catch the
    footer a child killed at MAX_WAIT_TEST writes."""
    return usable_testssl_json(path) and not interrupted_testssl_json(path)


def mass_timeout(n: int, parallel: int) -> int:
    """The one call's budget: rounds of MAX_WAIT_TEST plus a minute (parallel 1 = sequential)."""
    return math.ceil(n / parallel) * TESTSSL_MASS_MAX_WAIT + 60


def _stem(ip: str, port: int, name: str | None) -> str:
    """A target's own result-file stem: tls/<name>_<ip>_<port> for a name target — an edge serving
    two approved names holds two results, and one name pinned to two addresses holds two too, each
    answer speaking only for the address it connected to — and today's tls/<ip>_<port> for every
    other target. Every caller (planning, the call, the retry, the result read) goes through here."""
    return f"tls/{name}_{ip}_{port}" if name else f"tls/{ip}_{port}"


def _plan(ctx: StageContext, todo, mass: bool):
    """(to_start, failed, skipped, errors, skip_reasons): skip unknown STARTTLS and a database that refused this
    computer (skip_reason), never overwrite."""
    start: list[tuple[str, int, str | None, str | None]] = []
    failed = skipped = 0
    errors: dict[str, int] = {}
    skip_reasons: list[str] = []
    refused = refused_databases(ctx)
    for ip, port, service, name in todo:
        why = skip_reason((ip, port, service, name), refused)
        if why:
            skipped += 1
            skip_reasons.append(why)
            continue
        stem = _stem(ip, port, name)
        log = ctx.run_dir / f"{stem}.log"
        if (ctx.run_dir / f"{stem}.json").exists() or (
                mass and log.exists() and log.stat().st_size > 0):
            failed += 1                             # testssl would exit 253; never overwrite
            _bump(errors, "ERR_FCREATE")
            continue
        start.append((ip, port, starttls_protocol(service, port), name))
    return start, failed, skipped, errors, skip_reasons


def rounds_by_host(
        start: list[tuple[str, int, str | None, str | None]]
) -> list[list[tuple[str, int, str | None, str | None]]]:
    """Round k holds each host's k-th target (host order kept, no host twice in a round).
    Concatenated they are each host's 1st port, then each host's 2nd, ...: testssl starts children
    in file order, so the first MAX_PARALLEL of them spread over devices."""
    by_host: dict[str, list] = {}
    for t in start:
        by_host.setdefault(t[0], []).append(t)
    depth = max((len(v) for v in by_host.values()), default=0)
    return [[v[i] for v in by_host.values() if i < len(v)] for i in range(depth)]


def _with_note(result: StageResult, note: str | None) -> StageResult:
    if note:
        result.reason = f"{result.reason}; {note}" if result.reason else note
    return result


def _finish(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons, extra=None,
            note=None):
    return _with_note(_finish_counts(ctx, todo, issues, checked, failed, skipped, errors,
                                     skip_reasons, extra), note)


def _finish_counts(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons, extra=None):
    counts: dict = {"targets": len(todo), "checked": checked, "failed": failed,
                    "skipped": skipped, "issues": sum(len(v) for k, v in issues.items() if k != CERTS_KEY)}
    if issues.get(CERTS_KEY):               # read back by certread_counts, which owns the certread keys
        counts["certs_kept"] = len(issues[CERTS_KEY])
        counts["certread_whole"] = sum(certs.cert_read(r["cert"]) for r in issues[CERTS_KEY])
    if errors:
        counts["errors"] = errors
    if skip_reasons:
        counts["skip_reasons"] = skip_reasons
    counts |= extra or {}
    if todo and not checked:
        if failed:
            return StageResult("failed", reason=f"all {failed} TLS targets failed", counts=counts)
        (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
        return StageResult("done", counts=counts,
                           reason="; ".join(skip_reasons) if skip_reasons else None)
    (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
    return StageResult("done", counts=counts)


def run(ctx: StageContext) -> StageResult:
    result = _run(ctx)
    if result.state != "skipped":
        # run.json records where the parallelism came from (no run warning says it, NEXT 76)
        result.counts["parallel_source"] = ctx.tls_parallel_source
    return result


def _run(ctx: StageContext) -> StageResult:
    if usable(ctx, "testssl") is None:
        return StageResult("skipped", reason=unusable_reason(ctx, "testssl"))
    todo = targets(ctx)
    if todo is None:
        return StageResult("skipped", reason="no versions or httpx output to find TLS ports in")
    # NEXT 624b (§4.5): the table before `_plan`. Every call below is built from this list (the mass rounds, the
    # sequential singles, the name singles and the timed-out targets `_retry` gets), so a quiet target is never in
    # one. Each call site also re-reads the set, for a mark that lands mid-stage.
    todo, quiet_rows = without_quiet(ctx.guard, todo, ip_of=lambda t: t[0])
    (ctx.run_dir / "tls").mkdir(exist_ok=True)
    parallel = ctx.guard.mass_parallel()    # what the guard injects as MAX_PARALLEL (one value)
    # only a target that is the address itself may join the batch: the mass file carries one --ip
    # for the whole call, not one per line, and four children against one CDN host is what timed
    # out on 14 Nov. A name keeps to one testssl at a time, whatever the rest of the run does.
    plain = [t for t in todo if t[3] is None]
    named = [t for t in todo if t[3] is not None]
    start, *_ = _plan(ctx, plain, mass=True)
    reads, basis = cert_plan(ctx, start)    # SPEC 353-S2: chosen once, for every path below
    if parallel > 1 and len(start) >= 2:
        why = _mass_unwritable(ctx, start, reads)
        if why is None:
            result = _run_mass(ctx, plain, parallel, named, quiet_rows, reads)
        else:
            result = _run_sequential(ctx, todo, quiet_rows, reads)   # slower, but the TLS stage still runs
            result.counts["parallel_fallback"] = why
            result = _with_note(result, why)
    else:
        result = _run_sequential(ctx, todo, quiet_rows, reads)
    certread_counts(result.counts, reads, basis if start else None)
    note_not_checked(result.counts, quiet_rows)
    return result


def _quiet_now(ctx: StageContext, ip: str) -> bool:
    """§4.5, read again before a call: an unreadable set counts as quiet (fail closed, never probe)."""
    quiet = quiet_snapshot(ctx.guard)
    return quiet is None or ip in quiet


def _quiet_round(ctx: StageContext, rnd, quiet_rows: list | None = None) -> list:
    """§4.5, one mass round: take ONE snapshot for the round and use set membership (review r1 must-fix 5). A
    per-target `_quiet_now` copies the whole set every time, and `t not in kept` scans the kept list, so a
    /16-sized set made the round quadratic (probe C: 22 s at 4,096 targets and 65,536 quiet). An unreadable set
    leaves every target out (fail closed); each left-out target is recorded."""
    quiet = quiet_snapshot(ctx.guard)
    kept, dropped = [], []
    for t in rnd:
        (dropped if quiet is None or t[0] in quiet else kept).append(t)
    if quiet_rows is not None:
        quiet_rows += [{"item": t[0], "why": QUIET} for t in dropped]
    return kept


MASS_UNWRITABLE = ("run path cannot be written as a testssl targets line (a space, '+', non-ASCII "
                   "or another character outside [A-Za-z0-9._:/-], or a line too long); ran one testssl per target")


def _mass_unwritable(ctx: StageContext, start, reads: frozenset = frozenset()) -> str | None:
    """Why the mass file cannot be written here, or None. Its lines carry the absolute run path,
    which the testssl-mass grammar only accepts in [A-Za-z0-9._:/-]; the sequential path passes
    relative paths, so it still works under such a folder. Only the plain plan is ever given here,
    so a name never reaches a line of that file. Each line is checked as it will be written,
    cert read included (SPEC 353-S2), for its characters and for the guard's TESTSSL_MASS_MAX_LINE (r1 SR 4: the read
    makes a line 18 characters longer)."""
    gctx = Ctx(ctx.scope, ctx.run_dir, ctx.templates_dir or ctx.run_dir)
    tls_dir = str(mass_targets_path(gctx).parent)
    if not tls_dir.isascii() or not TESTSSL_LINE_TOKEN.fullmatch(tls_dir):
        return MASS_UNWRITABLE               # a space would also split the path into two tokens
    for t in start:
        line = mass_line(f"{t[0]}:{t[1]}", t[2], gctx, certread=_reads(t, reads))
        if (len(line) > TESTSSL_MASS_MAX_LINE or not line.isascii()
                or any(not TESTSSL_LINE_TOKEN.fullmatch(t) for t in line.split(" "))):
            return MASS_UNWRITABLE
    return None


def _single_argv(stem: str, ip: str, port: int, proto: str | None,
                 name: str | None, certread: bool = False) -> list[str]:
    """One target's own testssl call. Every option comes before the target, which testssl reads
    last, and the target is the final token. A name call carries testssl's own --ip pin, so the
    connection goes to the address this run vetted and the TLS is named after the name the run
    asked about; a plain call gets the guard's `--ip one` and connects to the target's own address.
    Either way the guard's forced `--nodns min` (SPEC 353-S2 v2) stops testssl's PTR and CAA
    lookups. `certread` adds --server-defaults after the checks in the argv (testssl still runs it
    before --vulnerable), never on a name call."""
    mid = ["--starttls", proto] if proto else []
    read = [TESTSSL_CERT_READ] if certread and name is None else []
    pin = ["--ip", ip] if name else []
    return ["--quiet", "--jsonfile", f"{stem}.json", *mid, *CHECKS, *read, *pin,
            f"{name or ip}:{port}"]


def _add_rows(issues: dict, ip: str, port: int, name: str | None, json_path: Path,
              certread: bool = False) -> None:
    """A checked target's rows, under the address it was pinned to (inventory, the rules and the
    device pages key on the address), each saying which port was tested and, for a name target,
    which name served it. A call that carried the cert read (SPEC 353-S2) also adds its
    certificate to tls.json's "certs" list; no other call's certificate rows are kept."""
    mark = {"port": port} if name is None else {"port": port, "name": name}
    rows = [r | mark for r in parse_testssl(json_path)]
    if rows:
        issues.setdefault(ip, []).extend(rows)
    cert = parse_testssl_cert(json_path) if certread and name is None else None
    if cert is not None:
        issues.setdefault(CERTS_KEY, []).append({"ip": ip, "port": port, "cert": cert})


def _timed_out(ctx: StageContext, target, read: bool, issues: dict, errors: dict, quiet_rows: list | None,
               tally: dict) -> tuple[int, int]:
    """(checked, failed) for a sequential call the guard killed at TARGET_TIMEOUT (353-S2 r1 SFH 2). A call that carried the
    cert read gets ONE retry without it (_retry, spec v2 b: testssl runs --server-defaults before --vulnerable, so a stalling
    read can use up the time first), counted in `tally` as the mass path counts its own (retried, recovered); a quiet mark
    before it, or the quiet gate on it, is "not checked" (a quiet row), never a failure. Any other timeout, and a retry with
    no answer either, is failed under TARGET_TIMED_OUT: a failed target always says why."""
    if read:
        if _quiet_now(ctx, target[0]):        # NEXT 624b: a mark that landed before the retry
            if quiet_rows is not None:
                quiet_rows.append({"item": target[0], "why": QUIET})
            return 0, 0
        outcome = _retry(ctx, target, issues, quiet_rows)
        if outcome == QUIET:                  # the race on the retry: not checked, never a failure
            return 0, 0
        tally["retried"] = tally.get("retried", 0) + 1
        if outcome:
            tally["recovered"] = tally.get("recovered", 0) + 1
            return 1, 0
    _bump(errors, TARGET_TIMED_OUT)
    return 0, 1


def _sequential(ctx: StageContext, start, issues: dict, errors: dict,
                skip_reasons: list[str], quiet_rows: list | None = None,
                reads: frozenset = frozenset(), tally: dict | None = None) -> tuple[int, int, int]:
    """One testssl at a time over `start`, rows, error names and skip reasons into the caller's: (checked,
    failed, skipped). A target that runs out of time here already had a call to itself, so it is not
    retried, unless that call carried the cert read (_timed_out: one retry without it, counted in `tally`); nor is one
    that answered "not a TLS server" (NEXT 327 r2: read as the mass path reads it)."""
    checked = failed = skipped = 0
    tally = {} if tally is None else tally
    seen: frozenset[tuple[str, int]] | None = None
    seen_read = False                        # SFH-9D ST6: None is "unreadable" now, so it is no "not read yet" mark
    for ip, port, proto, name in start:
        if _quiet_now(ctx, ip):              # NEXT 624b: a mark that landed after the stage's read
            if quiet_rows is not None:
                quiet_rows.append({"item": ip, "why": QUIET})
            continue
        stem = _stem(ip, port, name)
        read = _reads((ip, port, proto, name), reads)
        try:
            rc = ctx.guard.call("testssl", _single_argv(stem, ip, port, proto, name, certread=read),
                                f"{stem}.log", timeout=TARGET_TIMEOUT)
        except QuietRefused:                # the race: a one-target call is not checked, never a retry
            if quiet_rows is not None:
                quiet_rows.append({"item": ip, "why": QUIET})
            continue
        except subprocess.TimeoutExpired:
            n_checked, n_failed = _timed_out(ctx, (ip, port, proto, name), read, issues, errors, quiet_rows, tally)
            checked += n_checked
            failed += n_failed
            continue
        if rc == 245 and early_exit(ctx.run_dir / f"{stem}.json", f"{ip}:{port}", set()) == "not_tls":
            if not seen_read:                                       # ERR_CLUELESS with testssl's own not-TLS row
                seen, seen_read = seen_as_tls(ctx), True
            if not_tls_is_skip((ip, port, proto, name), seen):
                skipped += 1
                skip_reasons.append(f"{ip}:{port} {NOT_TLS}")
            else:
                failed += 1
                _bump(errors, NO_HANDSHAKE)
            continue
        if not isinstance(rc, int) or rc >= 240:
            failed += 1
            if isinstance(rc, int):
                _bump(errors, testssl_err_name(rc))
            continue
        json_path = ctx.run_dir / f"{stem}.json"
        if not usable_testssl_json(json_path):
            failed += 1
            continue
        checked += 1
        _add_rows(issues, ip, port, name, json_path, certread=read)
    return checked, failed, skipped


def _run_sequential(ctx: StageContext, todo, quiet_rows: list | None = None,
                    reads: frozenset = frozenset()) -> StageResult:
    issues: dict[str, list[dict]] = {}
    start, failed, skipped, errors, skip_reasons = _plan(ctx, todo, mass=False)
    tally: dict[str, int] = {}
    checked, failed_now, skipped_now = _sequential(ctx, start, issues, errors, skip_reasons,
                                                   quiet_rows, reads, tally)
    return _finish(ctx, todo, issues, checked, failed + failed_now, skipped + skipped_now, errors, skip_reasons,
                   tally)


def _retry(ctx: StageContext, target, issues: dict, quiet_rows: list | None = None):
    """A target the batch ran out of time on, given the one testssl it never had (or a sequential
    cert-read call that timed out, _timed_out): its own call, its own timeout, and `<stem>.retry.json`,
    because the first pass left <stem>.json and <stem>.log behind and testssl refuses to overwrite either. Never with the cert read (SPEC 353-S2 r1 #4):
    a read that timed out must not also cost the target's protocol and vulnerability rows twice.
    True when that second call answered, False when
    it did not, and QUIET when the quiet gate refused it (a one-target call: not checked, never a
    failure): the row is recorded here."""
    ip, port, proto, name = target
    stem = f"{_stem(ip, port, name)}.retry"
    try:
        rc = ctx.guard.call("testssl", _single_argv(stem, ip, port, proto, name), f"{stem}.log",
                            timeout=TARGET_TIMEOUT)
    except QuietRefused:                    # the race: one target, so "not checked", no second call
        if quiet_rows is not None:
            quiet_rows.append({"item": ip, "why": QUIET})
        return QUIET
    except subprocess.TimeoutExpired:
        return False
    if not isinstance(rc, int) or rc >= 240:
        return False
    json_path = ctx.run_dir / f"{stem}.json"
    if not answered_testssl_json(json_path):
        return False
    _add_rows(issues, ip, port, name, json_path)
    return True


def _write_targets_file(path: Path, text: str) -> None:
    """Create the targets file exclusively, owner-only, never through a symlink."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode("ascii"))
    finally:
        os.close(fd)


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _mass_call(ctx: StageContext, gctx, path: Path, items, parallel: int, tls_dir: Path,
               quiet_rows: list | None, refused: list[int], reads: frozenset = frozenset()):
    """One round's testssl-mass call, with 624d1's QuietRefused race clause (§4.3): on the gate's refusal
    rename the refused call's own file to `tls/targets-refused-<k>.txt` first (`_write_targets_file` is
    O_EXCL, so the re-call needs the path free; `<k>` is unique per refused call), re-read the quiet set,
    drop those items and call ONCE more. A second QuietRefused records its items "not checked" and the
    round goes on with no call (never a third). Under RECALL_FLOOR seconds left of the original's deadline
    the re-call is not started, its items "not checked" (why no_time).
    Returns (rc, budget_out, called, written, fatal): `called` is what the returned call covered (empty
    when no call was made); `written` is that call's file sha (None with `called` empty); `fatal` is the
    reason the stage must fail loudly (a rename or write that did not hold), else None."""
    timeout = mass_timeout(len(items), parallel)
    started = time.monotonic()
    recalled = False
    while True:
        text = "".join(mass_line(f"{t[0]}:{t[1]}", t[2], gctx, certread=_reads(t, reads)) + "\n"
                       for t in items)
        try:
            _write_targets_file(path, text)
        except FileExistsError:
            return None, False, [], None, "tls/targets.txt already exists; not overwritten"
        written = hashlib.sha256(text.encode("ascii")).hexdigest()
        try:
            rc = ctx.guard.call("testssl-mass",
                                ["--quiet", "--file", str(path), "--mode", "parallel"],
                                MASS_LOG, timeout=timeout)
            return rc, False, items, written, None
        except subprocess.TimeoutExpired:
            return None, True, items, written, None
        except QuietRefused:
            refused[0] += 1
            try:                              # keep the refused call's own file, then free the one path
                os.rename(path, tls_dir / f"targets-refused-{refused[0]}.txt")
            except OSError as exc:
                # Review MINOR-4 [J]: the brief would have this round's items read "not checked" and the
                # stage go on, but a failed rename is kept as a stage failure (fail closed): the refused
                # file could not be kept and the one vetted path is not known free. The pen accepted
                # this deviation in writing; no re-call is made.
                return None, False, [], None, f"could not keep the refused testssl targets file: {exc}"
        if recalled:                          # a second QuietRefused: not checked, stage goes on, no third
            if quiet_rows is not None:
                quiet_rows += second_refusal_rows(ctx.guard, items, lambda t: t[0])
            return None, False, [], None, None
        kept, rows = recall_items(ctx.guard, items, lambda t: t[0])
        if quiet_rows is not None:
            quiet_rows += rows
        if not kept:                          # the race left nothing to call (n4)
            return None, False, [], None, None
        left = recall_left(started, timeout)
        if left < RECALL_FLOOR:
            if quiet_rows is not None:
                quiet_rows += no_time_rows(kept, lambda t: t[0])
            return None, False, [], None, None
        items = kept
        timeout = recall_timeout(mass_timeout(len(kept), parallel), left)
        recalled = True


def _run_mass(ctx: StageContext, todo, parallel: int, named=(),
              quiet_rows: list | None = None, reads: frozenset = frozenset()) -> StageResult:
    """The one testssl-mass call over `todo`, this run's own addresses. `named` are its name
    targets: never a line of that file (one --ip for the whole call, not one per line, and four
    children against one CDN host is what timed out on 14 Nov), so they run here one testssl at a
    time. A target the batch ran out of time on is retried once, sequentially, before the counts.
    A mass call this stage could not make at all (no tls/ dir, an existing targets.txt, the sha256
    tripwire) fails the whole stage, name targets included: nothing from it is reported."""
    issues: dict[str, list[dict]] = {}
    checked = 0
    start, failed, skipped, errors, skip_reasons = _plan(ctx, todo, mass=True)
    gctx = Ctx(ctx.scope, ctx.run_dir, ctx.templates_dir or ctx.run_dir)
    path = mass_targets_path(gctx)
    tls_dir = path.parent
    extra = {"mode": "parallel", "parallel": parallel}
    if tls_dir.is_symlink() or not tls_dir.is_dir():
        return StageResult("failed", reason="tls/ is not a real directory in the run folder",
                           counts=extra)
    scale = ctx.intensity.preset == "scale"
    rounds = rounds_by_host(start)
    start = [t for rnd in rounds for t in rnd]
    per_host: dict[str, int] = {}
    for ip, _, _proto, _name in start:
        per_host[ip] = per_host.get(ip, 0) + 1
    extra["max_tls_ports_per_host"] = max(per_host.values())
    note = None
    if scale:
        extra["rounds"] = len(rounds)
    else:
        rounds = [start]                  # today: one call over every target, round robin by host
        crowded = [ip for ip in per_host if per_host[ip] > len(per_host)]
        note = (f"{', '.join(f'{ip} has {per_host[ip]} TLS ports' for ip in crowded)}, more than "
                f"the {len(per_host)} hosts in the batch: several of its testssl checks can run at "
                "once; lower intensity.tls_parallel for this site to limit that") \
            if crowded else None
    judged: list[tuple[tuple, bool]] = []     # (target, its batch ran out of the guard's budget)
    mass_rounds = 0
    refused = [0]                             # 624d1: <k> is unique per refused call (spec r3 n2)
    for k, rnd in enumerate(rounds, 1):
        rnd = _quiet_round(ctx, rnd, quiet_rows)
        if len(rnd) < 2:                      # a lone target: the sequential path, a testssl to itself
            n_checked, n_failed, n_skipped = _sequential(ctx, rnd, issues, errors, skip_reasons,
                                                         quiet_rows, reads, extra)
            checked += n_checked
            failed += n_failed
            skipped += n_skipped
            continue
        mass_rounds += 1
        rc, budget_out, called, written, fatal = _mass_call(
            ctx, gctx, path, rnd, parallel, tls_dir, quiet_rows, refused, reads)
        if fatal is not None:
            return StageResult("failed", reason=fatal, counts=extra)
        if mass_rounds == 1 and written is not None:
            extra["targets_file_sha256"] = written
        if not called:           # the race left nothing to call, or a second refusal ended the round
            continue
        if budget_out:
            extra["batch_budget_exhausted"] = True
            spent = f"batch budget of {mass_timeout(len(called), parallel)} s exhausted"
            note = f"{note}; {spent}" if note else spent
        if isinstance(rc, int):  # the parent's own exit code, named as the sequential path does
            extra["mass_exit"] = max(rc, extra.get("mass_exit", rc))
            if rc >= 240:
                _bump(errors, f"mass parent: {testssl_err_name(rc)}")
                parent = f"testssl-mass exited {rc} ({testssl_err_name(rc)})"
                note = f"{note}; {parent}" if note else parent
        observed = _sha256(path)
        if observed != written:  # nothing from this call is trusted: every started target failed
            counts = {"targets": len(todo), "checked": 0, "failed": failed + len(start),
                      "skipped": skipped, "targets_file_sha256_observed": observed} | extra
            return StageResult("failed", reason="tls/targets.txt changed during the testssl call "
                               "(sha256 tripwire); results not trusted", counts=counts)
        judged += [(t, budget_out) for t in called]
        if scale:                # free the one path the guard accepts for the next round's file
            os.rename(path, tls_dir / f"targets-round-{k}.txt")
    # The run's name targets, one testssl at a time: their results are the run's own, whatever the
    # batch did, so they are counted here and never retried below.
    n_start, n_failed, n_skipped, n_errors, n_skip_reasons = _plan(ctx, named, mass=False)
    n_checked, n_failed_now, n_skipped_now = _sequential(ctx, n_start, issues, errors, skip_reasons,
                                                         quiet_rows)
    checked += n_checked
    failed += n_failed + n_failed_now
    skipped += n_skipped + n_skipped_now
    skip_reasons += n_skip_reasons
    for key, n in n_errors.items():
        errors[key] = errors.get(key, 0) + n
    todo = [*todo, *named]
    # Every target of the batch is judged on its own JSON. One the batch ran out of time on says
    # nothing about the host, only about the batch it was in, so it waits for the one call below
    # and its error name is only recorded when that call gives no answer either.
    timed_out: list[tuple[tuple, str]] = []
    killed = killed_in_mass_log(ctx.run_dir)
    seen = seen_as_tls(ctx)
    for (ip, port, proto, name), budget_out in judged:
        json_path = ctx.run_dir / f"{_stem(ip, port, name)}.json"
        if budget_out and (interrupted_testssl_json(json_path)
                           or not usable_testssl_json(json_path)):
            # the group TERM also runs a child's trap: the two cannot be told apart here
            timed_out.append(((ip, port, proto, name), MASS_BUDGET))
            continue
        if interrupted_testssl_json(json_path):
            # NEXT 327: the footer alone does not say a kill; testssl's own words decide (early_exit)
            how = early_exit(json_path, f"{ip}:{port}", killed)
            if how == "not_tls" and not_tls_is_skip((ip, port, proto, name), seen):
                skipped += 1                         # nothing to retry: the service answered, without TLS
                skip_reasons.append(f"{ip}:{port} {NOT_TLS}")
                continue
            if how == "not_tls" and seen is None:    # SFH-9D ST6: evidence unreadable: failed, and no retry is added
                failed += 1
                _bump(errors, NO_HANDSHAKE)
                continue
            timed_out.append(((ip, port, proto, name), NO_HANDSHAKE if how == "not_tls"     # seen as TLS: r2
                              else MASS_CONNECT if how == "connect" else MASS_TIMEOUT))
            continue
        if not usable_testssl_json(json_path):
            failed += 1
            _bump(errors, MASS_SCANPROBLEM if _has_scanproblem(json_path) else MASS_UNKNOWN)
            continue
        checked += 1
        _add_rows(issues, ip, port, name, json_path,
                  certread=_reads((ip, port, proto, name), reads))
    retried = recovered = 0
    for target, err_name in timed_out:
        if _quiet_now(ctx, target[0]):                # NEXT 624b: a mark that landed before the retry
            if quiet_rows is not None:
                quiet_rows.append({"item": target[0], "why": QUIET})
            continue
        outcome = _retry(ctx, target, issues, quiet_rows)
        if outcome == QUIET:                          # the race on the retry: not checked, never a failure
            continue
        retried += 1                                  # ONCE, and one testssl at a time
        if outcome:
            checked += 1
            recovered += 1
        else:
            failed += 1
            _bump(errors, err_name)
    if retried:                                       # plus any a lone round's timed-out read made (_timed_out)
        extra["retried"] = extra.get("retried", 0) + retried
    if recovered:
        extra["recovered"] = extra.get("recovered", 0) + recovered
    return _finish(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons, extra,
                   note=note)
