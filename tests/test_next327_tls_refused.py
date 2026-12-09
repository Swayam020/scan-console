"""NEXT 327 (1 Dec office QA): the TLS step said "timed out" on three targets that never timed out.

Commit 1, a database that refused this computer: nmap -sV already read the MySQL/MariaDB answer "Host ... is not allowed to
connect" and tagged it `unauthorized` (nmap-service-probes: `i/unauthorized/`, the last word of versions.json "product").
Such a server sends an error packet, never a handshake, so `testssl --starttls mysql` cannot test it. The target is skipped
before any call, with a plain reason; nothing else changes. The skip only ever removes a call.

Fakes only (FakeGuard, documentation addresses); no testssl, no network."""
import json
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, make_scope, tool_infos
from scanengine import pipeline
from scanengine.guard import QuietRefused
from scanengine.intensity import SCALE, Intensity
from scanengine.stages import tls
from test_stages import TESTSSL_JSON

SEQUENTIAL = Intensity(50, 10, 1)
SCOPE = make_scope(["192.0.2.0/24"])
REFUSED = "the database refused this computer; TLS not checked"


def versions(run_dir, table):
    """table: ip -> [(port, service, product)], as parsers._port writes them (product = nmap product, version, extrainfo)."""
    (run_dir / "versions.json").write_text(json.dumps(
        {ip: {"ports": [{"port": n, "proto": "tcp", "service": svc, "product": product, "version": "",
                         "scripts": {}, "cert_sha1": None} for n, svc, product in ps], "hostscripts": {}}
         for ip, ps in table.items()}))


def recording_guard(tmp_path):
    """Every testssl / testssl-mass call is recorded; each target named in it gets a good JSON."""
    called: list[str] = []

    def one(toks):
        """'[--starttls <p> ]<ip>:<port>' for one testssl line, and its good JSON written."""
        proto = f"--starttls {toks[toks.index('--starttls') + 1]} " if "--starttls" in toks else ""
        called.append(proto + toks[-1])
        (tmp_path / toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)

    def handler(tool, args, log):
        if tool == "testssl-mass":
            for line in Path(args[args.index("--file") + 1]).read_text().splitlines():
                one(line.split(" "))
            return 0
        assert tool == "testssl", tool
        one(args)
        return 0
    return FakeGuard(tmp_path, handler=handler), called


TABLE = {
    "192.0.2.5": [(3306, "mysql", "MySQL unauthorized")],                                   # nmap-service-probes 2233
    "192.0.2.6": [(3306, "mysql", "MariaDB 10.3.23 or earlier unauthorized")],              # 2234
    "192.0.2.7": [(3306, "mysql", "MariaDB 10.3.24 or later unauthorized")],                # 2236
    "192.0.2.8": [(3306, "mysql", "MySQL 8.0.36"), (443, "https", "nginx")],                # answers: still tested
}


def run(tmp_path, table, intensity=SEQUENTIAL):
    versions(tmp_path, table)
    guard, called = recording_guard(tmp_path)
    ctx = make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=intensity, scope=SCOPE)
    return tls.run(ctx), called, ctx


def test_a_database_that_refused_this_computer_gets_no_testssl_call_and_a_plain_reason(tmp_path):
    result, called, _ = run(tmp_path, TABLE)
    assert sorted(called) == ["--starttls mysql 192.0.2.8:3306", "192.0.2.8:443"]
    assert result.state == "done" and result.counts["checked"] == 2
    assert result.counts["skipped"] == 3 and result.counts["failed"] == 0 and "errors" not in result.counts
    assert sorted(result.counts["skip_reasons"]) == [f"192.0.2.{i}:3306 {REFUSED}" for i in (5, 6, 7)]
    assert not list((tmp_path / "tls").glob("192.0.2.[567]_*"))          # no file of theirs: never started


def test_the_mass_path_skips_it_too(tmp_path):
    result, called, _ = run(tmp_path, TABLE, intensity=Intensity(50, 10, 4))
    assert sorted(called) == ["--starttls mysql 192.0.2.8:3306", "192.0.2.8:443"]
    assert result.counts["skipped"] == 3 and result.counts["checked"] == 2 and result.counts["mode"] == "parallel"


def test_only_one_refused_target_reads_its_reason_as_the_stage_reason(tmp_path):
    result, called, _ = run(tmp_path, {"192.0.2.5": [(3306, "mysql", "MySQL unauthorized")]})
    assert called == [] and result.state == "done" and result.reason == f"192.0.2.5:3306 {REFUSED}"


def test_the_tag_counts_only_as_nmap_writes_it_on_a_mysql_service(tmp_path):
    """The last word of product, on a service nmap named mysql. Anything else is tested as before: the rule never widens."""
    table = {
        "192.0.2.10": [(3306, "mysql", "MySQL")],                                     # answered: no tag
        "192.0.2.11": [(3306, "mysql", "MySQL unauthorized-ish lab")],                # not the tag
        "192.0.2.12": [(3306, "mysql", "unauthorized MySQL")],                        # not last
        "192.0.2.13": [(443, "https", "Apache httpd unauthorized")],                  # not a database
        "192.0.2.14": [(5432, "postgresql", "PostgreSQL DB unauthorized")],           # MySQL only (nmap's tag)
    }
    result, called, _ = run(tmp_path, table)
    assert sorted(called) == ["--starttls mysql 192.0.2.10:3306", "--starttls mysql 192.0.2.11:3306",
                              "--starttls mysql 192.0.2.12:3306", "--starttls postgres 192.0.2.14:5432",
                              "192.0.2.13:443"]
    assert result.counts["skipped"] == 0


def test_the_skip_only_removes_calls(tmp_path):
    """Probe-path lens: the calls made with the tag are exactly those made without it, minus the refused targets."""
    untagged = {ip: [(p, s, prod.replace(" unauthorized", "")) for p, s, prod in ps] for ip, ps in TABLE.items()}
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _, without, _ = run(tmp_path / "a", untagged)
    _, with_tag, _ = run(tmp_path / "b", TABLE)
    assert set(with_tag) < set(without)
    assert set(without) - set(with_tag) == {f"--starttls mysql 192.0.2.{i}:3306" for i in (5, 6, 7)}


def test_the_estimate_counts_only_the_calls_the_stage_makes(tmp_path):
    versions(tmp_path, TABLE)
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl"), intensity=Intensity(50, 10, 4),
                   scope=SCOPE)
    exact = pipeline._exact_inputs("tls", ctx)
    # NEXT 341: the RDP counts of each call (none here: the refused MySQL ports and the web ones are no RDP)
    assert exact == {"targets": 5, "round_sizes": [2], "named": 0, "rdp_rounds": [0], "rdp_named": 0}


# --- commit 2: a testssl that ended by itself is not a timeout ---------------------------------------------------------------
# testssl writes its `scanTime: Scan interrupted` footer whenever SCAN_TIME is 0: on a MAX_WAIT_TEST kill (its TERM trap), and
# also when it exits early on its own (fatal(), or "doesn't seem to be a TLS/SSL enabled server" then exit under
# --warnings batch). The stage read every such footer as a timeout. Now, by testssl's own words, in this order:
#   (a) the mass log says the parent killed it ("Test timed out before it completed."): timed out + its one retry, as before;
#   (c) a FATAL scanProblem "Can't connect to '<ip>:<port>'": could not connect + its one retry (a refused connect can pass);
#   (b) "<ip>:<port> doesn't seem to be a TLS/SSL enabled server.": skipped, "this service did not offer TLS", no retry;
#   anything else, or a mass log that cannot be read: timed out + retry, as before (never skipped).
# The row and log shapes are the 1 Dec office run's (testssl 3.2.5), with documentation addresses.
MASS = Intensity(50, 10, 4)
NOT_TLS_REASON = "this service did not offer TLS"


def _rows(*rows):
    return json.dumps([{"id": "cmdline_ip-target", "severity": "WARN", "finding": "Target is not a server name: results "
                        "may be completely wrong, at minimum trust may show false results."}, *rows,
                       {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}])


def not_tls(target):
    return {"id": "optimal_proto", "severity": "WARN", "finding": f"{target} doesn't seem to be a TLS/SSL enabled server."}


def cannot_connect(target):
    return {"id": "scanProblem", "severity": "FATAL",
            "finding": f"Can't connect to '{target}' Make sure a firewall is not between you and your scanning target!"}


KILLED_ROWS = _rows({"id": "SSLv2", "severity": "OK", "finding": "not offered"})          # what a killed child leaves


def play(tmp_path, bodies, killed=(), log=True, retry_answers=(), kill_line="Test timed out before it completed.",
         colour=lambda line: line):
    """testssl-mass: each line's JSON from `bodies` (target -> text; default a good one) and the parent's log block for it,
    "Test timed out before it completed." for a target in `killed`; `log=False` writes no mass log. A single `testssl` call is a
    retry: recorded, answered with a good JSON only for a target in `retry_answers`."""
    seen = {"retries": []}

    def handler(tool, args, logname):
        if tool == "testssl":
            seen["retries"].append(args[-1])
            if args[-1] in retry_answers:
                (tmp_path / args[args.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
            return 0
        assert tool == "testssl-mass", tool
        out = []
        for line in Path(args[args.index("--file") + 1]).read_text().splitlines():
            toks = line.split(" ")
            target, js = toks[-1], tmp_path / toks[toks.index("--jsonfile") + 1]
            js.write_text(bodies.get(target, TESTSSL_JSON))
            out += [colour("=" * 40), colour(f"/usr/bin/testssl --quiet --mode parallel --jsonfile {js} {' '.join(toks[2:])}")]
            out += ["", colour(kill_line), ""] if target in killed else \
                   [f" Start 2026-12-01 10:44:21        -->> {target} <<--", f" Done 2026-12-01 10:45:21 [  60s] -->> {target} <<--"]
        if log:
            with open(tmp_path / tls.MASS_LOG, "a") as f:
                f.write("\n".join(["", "====== Running in file batch mode with file=\"x\" ======", "", *out, ""]))
        return 0
    return FakeGuard(tmp_path, handler=handler), seen


DB, ALT, WEB = "192.0.2.5:3306", "192.0.2.6:7070", "192.0.2.7:443"


def judge(tmp_path, bodies, wrap=None, **kw):
    versions(tmp_path, {"192.0.2.5": [(3306, "mysql", "MySQL")], "192.0.2.6": [(7070, "realserver", "")],
                        "192.0.2.7": [(443, "https", "nginx")]})
    (tmp_path / "versions.json").write_text((tmp_path / "versions.json").read_text().replace(
        '"service": "realserver", "product": "", "version": "", "scripts": {}',
        '"service": "realserver", "product": "", "version": "", "scripts": {"ssl-cert": "x"}'))
    guard, seen = play(tmp_path, bodies, **kw)
    if wrap is not None:                     # 624d1: the race this test injects into the guard's handler
        quiet = wrap(guard)
        guard.quiet_set = lambda: frozenset(quiet)
    return tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=MASS, scope=SCOPE)), seen


def test_b_a_service_that_did_not_offer_tls_is_skipped_with_no_retry(tmp_path):
    result, seen = judge(tmp_path, {DB: _rows(not_tls(DB))})
    assert seen["retries"] == []
    assert result.counts["checked"] == 2 and result.counts["failed"] == 0 and result.counts["skipped"] == 1
    assert result.counts["skip_reasons"] == [f"{DB} {NOT_TLS_REASON}"]
    assert "errors" not in result.counts and "retried" not in result.counts


def test_c_a_refused_connect_is_could_not_connect_and_keeps_its_one_retry(tmp_path):
    result, seen = judge(tmp_path, {ALT: _rows(cannot_connect(ALT))})
    assert seen["retries"] == [ALT]
    assert result.counts["failed"] == 1 and result.counts["errors"] == {tls.MASS_CONNECT: 1}
    assert tls.MASS_CONNECT == "mass-mode: could not connect" and result.counts["retried"] == 1
    assert result.counts["skipped"] == 0


def test_c_a_retry_that_connects_is_checked(tmp_path):
    result, seen = judge(tmp_path, {ALT: _rows(cannot_connect(ALT))}, retry_answers={ALT})
    assert seen["retries"] == [ALT] and result.counts["checked"] == 3 and result.counts["recovered"] == 1
    assert "errors" not in result.counts


def test_a_a_kill_in_the_mass_log_stays_a_timeout_whatever_the_rows_say(tmp_path):
    bodies = {DB: _rows(not_tls(DB)), ALT: _rows(cannot_connect(ALT)), WEB: KILLED_ROWS}
    result, seen = judge(tmp_path, bodies, killed={DB, ALT, WEB})
    assert sorted(seen["retries"]) == sorted([DB, ALT, WEB])
    assert result.counts["errors"] == {tls.MASS_TIMEOUT: 3} and result.counts["skipped"] == 0


def bold(line):
    return f"\x1b[1m{line}\x1b[m"


@pytest.mark.parametrize("kw", [{"colour": bold}, {"kill_line": "Test was stopped before it completed."},
                                {"colour": bold, "kill_line": "Test was stopped before it completed."}],
                         ids=["colour-codes", "stopped", "both"])
def test_a_kill_is_read_through_colour_codes_and_in_either_of_the_parents_words(tmp_path, kw):
    """Review S2 (critical 1ad5e5bb): testssl 3.2.5 prints the bar, command line and kill line uncoloured, and "stopped" comes
    from the parent's own cleanup(); a later version that colours them, or that stop, must still keep the killed child's retry
    even when its JSON already holds the not-TLS row."""
    result, seen = judge(tmp_path, {DB: _rows(not_tls(DB))}, killed={DB}, **kw)
    assert seen["retries"] == [DB]
    assert result.counts["errors"] == {tls.MASS_TIMEOUT: 1} and result.counts["skipped"] == 0
    assert tls.killed_in_mass_log(tmp_path) == {"192.0.2.5_3306.json"}


def test_scan_problem_is_read_before_not_tls(tmp_path):
    result, seen = judge(tmp_path, {DB: _rows(not_tls(DB), cannot_connect(DB))})
    assert seen["retries"] == [DB] and result.counts["errors"] == {tls.MASS_CONNECT: 1}


@pytest.mark.parametrize("bodies, kw", [
    ({DB: _rows(not_tls(DB))}, {"log": False}),                                     # no mass log: a kill cannot be ruled out
    ({DB: _rows(not_tls("192.0.2.9:3306"))}, {}),                                   # another target's words
    ({DB: _rows(not_tls(DB) | {"severity": "INFO"})}, {}),                          # not testssl's row
    ({DB: _rows(not_tls(DB) | {"id": "service"})}, {}),
    ({DB: _rows({"id": "optimal_proto", "severity": "WARN", "finding": f"Your OpenSSL is not IPv6 aware, or {DB} "
                 "doesn't seem to be a TLS/SSL enabled server."})}, {}),            # the IPv6 variant is not read
    ({ALT: _rows(cannot_connect("192.0.2.9:7070"))}, {}),
    ({ALT: _rows(cannot_connect(ALT) | {"severity": "WARN"})}, {}),
    ({WEB: KILLED_ROWS}, {}),                                                       # a footer with no early-exit words
], ids=["no-log", "other-target", "not-warn", "other-id", "ipv6-variant", "connect-other-target", "connect-not-fatal",
        "plain-footer"])
def test_anything_not_classified_stays_a_timeout_with_its_retry(tmp_path, bodies, kw):
    result, seen = judge(tmp_path, bodies, **kw)
    (target,) = bodies
    assert seen["retries"] == [target]
    assert result.counts["errors"] == {tls.MASS_TIMEOUT: 1} and result.counts["skipped"] == 0


def test_a_kill_line_with_no_command_line_before_it_classifies_nothing(tmp_path):
    """The parent prints the target's command line before its verdict; a kill line not under one cannot be placed, so no
    target of that log is read as an early exit."""
    bodies = {DB: _rows(not_tls(DB))}
    result, seen = judge(tmp_path, bodies)
    log = (tmp_path / tls.MASS_LOG)
    log.write_text("Test timed out before it completed.\n" + log.read_text())
    assert tls.killed_in_mass_log(tmp_path) is None
    assert tls.killed_in_mass_log(tmp_path / "nowhere") is None


def test_the_kill_reader_names_the_killed_json_files(tmp_path):
    judge(tmp_path, {}, killed={ALT})
    assert tls.killed_in_mass_log(tmp_path) == {"192.0.2.6_7070.json"}


def test_the_label_fix_removes_a_retry_only_for_a_service_that_did_not_offer_tls(tmp_path):
    """Probe-path lens: against today (every footer retried), only case (b) loses its one retry; nothing else changes."""
    bodies = {DB: _rows(not_tls(DB)), ALT: _rows(cannot_connect(ALT)), WEB: KILLED_ROWS}
    (tmp_path / "now").mkdir()
    (tmp_path / "today").mkdir()
    _, now = judge(tmp_path / "now", bodies)
    _, today = judge(tmp_path / "today", bodies, log=False)             # no log: every footer is read as before
    assert sorted(today["retries"]) == sorted([DB, ALT, WEB])
    assert sorted(now["retries"]) == sorted([ALT, WEB])


# --- r2, the pen's S1 ruling (1 Dec): "not a TLS server" on a port nmap or httpx saw as TLS is a failure, not a skip ----------
# testssl sends no SNI to an IP target, so a TLS server that wants one answers "doesn't seem to be a TLS/SSL enabled server".
# (b) stays skipped with no retry ONLY for a STARTTLS target or a port with no TLS evidence (no ssl-cert script, no ssl/ or tls/
# prefix, not https in nmap's name, no https row from httpx). A port seen as TLS is failed, "testssl found no TLS handshake on
# this service", and keeps the mass path's one retry. The sequential path (ERR_CLUELESS + that row) reads the same way; it
# had its own call already and gets no retry, as before: no call is added.
NO_HANDSHAKE = "testssl found no TLS handshake on this service"
SNI = "192.0.2.20:443"       # nmap: https, no certificate read (ssl-cert needs the handshake too): the SNI scenario
BARE_SSL = "192.0.2.26:4443"  # nmap: a bare `ssl` (its TLS probe got a fatal alert), no certificate (r2 review M1)
CERT = "192.0.2.21:8443"     # nmap: an unnamed service, but its ssl-cert script read a certificate
HTTPX = "192.0.2.22:9443"    # nmap: http, no certificate; httpx reached it over https
LDAPS = "192.0.2.23:636"     # no versions entry, tested by port number: no TLS evidence from nmap or httpx
STARTTLS = "192.0.2.24:3306"  # mysql, STARTTLS
STARTTLS_CERT = "192.0.2.25:389"  # ldap, STARTTLS, its ssl-cert read a certificate: still STARTTLS, so skipped


def seen_as_tls_run(tmp_path):
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.20": {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "",
                                  "scripts": {}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.26": {"ports": [{"port": 4443, "proto": "tcp", "service": "ssl", "product": "", "version": "",
                                  "scripts": {}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.21": {"ports": [{"port": 8443, "proto": "tcp", "service": "unknown", "product": "", "version": "",
                                  "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.22": {"ports": [{"port": 9443, "proto": "tcp", "service": "http", "product": "", "version": "",
                                  "scripts": {}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.25": {"ports": [{"port": 389, "proto": "tcp", "service": "ldap", "product": "", "version": "",
                                  "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.24": {"ports": [{"port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "",
                                  "scripts": {}, "cert_sha1": None}], "hostscripts": {}},
    }))
    # a host whose -sV call gave nothing: tested by its port number alone (tls.targets), so no TLS evidence
    (tmp_path / "ports.json").write_text(json.dumps({"192.0.2.23": [{"port": 636, "proto": "tcp", "service": ""}]}))
    (tmp_path / "httpx.json").write_text(json.dumps({"url": f"https://{HTTPX}", "host": "192.0.2.22", "port": "9443",
                                                     "scheme": "https", "status_code": 200}) + "\n")


ALL5 = (SNI, BARE_SSL, CERT, HTTPX, LDAPS, STARTTLS, STARTTLS_CERT)
SEEN = (SNI, BARE_SSL, CERT, HTTPX)


def test_r2_mass_a_port_seen_as_tls_is_failed_with_its_retry_and_the_rest_skipped(tmp_path):
    seen_as_tls_run(tmp_path)
    guard, seen = play(tmp_path, {t: _rows(not_tls(t)) for t in ALL5})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=MASS, scope=SCOPE))
    assert sorted(seen["retries"]) == sorted(SEEN)
    assert result.counts["failed"] == 4 and result.counts["errors"] == {NO_HANDSHAKE: 4}
    assert tls.NO_HANDSHAKE == NO_HANDSHAKE and result.counts["retried"] == 4
    assert result.counts["skipped"] == 3
    assert sorted(result.counts["skip_reasons"]) == sorted(f"{t} {NOT_TLS_REASON}" for t in (LDAPS, STARTTLS, STARTTLS_CERT))


def test_r2_mass_the_sni_case_recovers_when_its_retry_answers(tmp_path):
    seen_as_tls_run(tmp_path)
    guard, seen = play(tmp_path, {SNI: _rows(not_tls(SNI))}, retry_answers={SNI})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=MASS, scope=SCOPE))
    assert seen["retries"] == [SNI] and result.counts["recovered"] == 1 and result.counts["checked"] == 7
    assert "errors" not in result.counts and result.counts["skipped"] == 0


def play_sequential(tmp_path, bodies, rcs):
    """`testssl` one target at a time: the JSON from `bodies` (default a good one), the exit code from `rcs` (default 0)."""
    calls: list[str] = []

    def handler(tool, args, log):
        assert tool == "testssl", tool
        calls.append(args[-1])
        (tmp_path / args[args.index("--jsonfile") + 1]).write_text(bodies.get(args[-1], TESTSSL_JSON))
        return rcs.get(args[-1], 0)
    return FakeGuard(tmp_path, handler=handler), calls


def test_r2_sequential_reads_err_clueless_with_the_row_the_same_way_and_adds_no_call(tmp_path):
    seen_as_tls_run(tmp_path)
    guard, calls = play_sequential(tmp_path, {t: _rows(not_tls(t)) for t in ALL5}, {t: 245 for t in ALL5})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL, scope=SCOPE))
    assert sorted(calls) == sorted(ALL5)                                  # one call each, as before: no retry
    assert result.counts["failed"] == 4 and result.counts["errors"] == {NO_HANDSHAKE: 4}
    assert result.counts["skipped"] == 3
    assert sorted(result.counts["skip_reasons"]) == sorted(f"{t} {NOT_TLS_REASON}" for t in (LDAPS, STARTTLS, STARTTLS_CERT))


@pytest.mark.parametrize("body, rc", [
    (_rows(not_tls(SNI)), 246),                                        # the row, but another exit code
    (_rows(), 245),                                                    # ERR_CLUELESS without the row
    (_rows(not_tls("192.0.2.9:443")), 245),                            # another target's words
    (_rows(cannot_connect(SNI), not_tls(SNI)), 245),                   # scanProblem is read first
], ids=["other-rc", "no-row", "other-target", "connect-first"])
def test_r2_sequential_anything_else_stays_as_today(tmp_path, body, rc):
    seen_as_tls_run(tmp_path)
    guard, calls = play_sequential(tmp_path, {SNI: body}, {SNI: rc})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL, scope=SCOPE))
    assert calls.count(SNI) == 1
    assert result.counts["failed"] == 1 and result.counts["errors"] == {tls.testssl_err_name(rc): 1}
    assert result.counts["skipped"] == 0


def test_r2_the_tls_evidence_is_read_from_nmap_and_httpx(tmp_path):
    seen_as_tls_run(tmp_path)
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl"), intensity=MASS, scope=SCOPE)
    assert sorted(f"{ip}:{port}" for ip, port, _s, _n in tls.targets(ctx)) == sorted(ALL5)
    assert tls.seen_as_tls(ctx) == {("192.0.2.20", 443), ("192.0.2.21", 8443), ("192.0.2.22", 9443), ("192.0.2.25", 389),
                                    ("192.0.2.26", 4443)}
    assert tls.seen_as_tls(make_ctx(tmp_path / "nowhere", FakeGuard(tmp_path), scope=SCOPE)) == frozenset()


def test_r3_every_port_targets_accepts_on_nmap_evidence_alone_is_seen_as_tls(tmp_path):
    """r2 review M1: one rule (_tls_evidence) for both, so a port can never be a TLS target for nmap's reasons and then read
    as "no TLS evidence"."""
    shapes = [("https", {}), ("ssl", {}), ("ssl/http", {}), ("http", {"ssl-cert": "x"}), ("unknown", {"ssl-cert": "x"}),
              ("http-proxy", {}), ("unknown", {})]
    (tmp_path / "versions.json").write_text(json.dumps({f"192.0.2.{30 + i}": {"ports": [
        {"port": 8000 + i, "proto": "tcp", "service": svc, "product": "", "version": "", "scripts": sc, "cert_sha1": None}],
        "hostscripts": {}} for i, (svc, sc) in enumerate(shapes)}))
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl"), intensity=MASS, scope=SCOPE)
    implicit = {(ip, port) for ip, port, svc, _n in tls.targets(ctx) if tls.starttls_protocol(svc, port) is None}
    assert implicit == set(tls.seen_as_tls(ctx)) == {(f"192.0.2.{30 + i}", 8000 + i) for i in range(5)}


def test_r3_a_lone_last_round_target_under_scale_counts_its_skip(tmp_path):
    """r2 review S1: the lone-round call site of _sequential. Host .40 has two STARTTLS ports, .41 one https port: under
    `scale` round 1 is a mass call over one port of each, round 2 is .40's other port alone, one testssl of its own, which
    answers "not a TLS server" (245): skipped, counted."""
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.40": {"ports": [{"port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "",
                                  "scripts": {}, "cert_sha1": None},
                                 {"port": 389, "proto": "tcp", "service": "ldap", "product": "", "version": "",
                                  "scripts": {}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.41": {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "",
                                  "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}}}))
    tools = []

    def handler(tool, args, log):
        tools.append(tool)
        if tool == "testssl-mass":
            for line in Path(args[args.index("--file") + 1]).read_text().splitlines():
                toks = line.split(" ")
                (tmp_path / toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
            return 0
        (tmp_path / args[args.index("--jsonfile") + 1]).write_text(_rows(not_tls(args[-1])))
        return 245
    guard = FakeGuard(tmp_path, handler=handler)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SCALE, scope=SCOPE))
    assert tools == ["testssl-mass", "testssl"] and result.counts["rounds"] == 2
    assert result.counts["targets"] == 3 and result.counts["checked"] == 2 and result.counts["failed"] == 0
    assert result.counts["skipped"] == 1 and len(result.counts["skip_reasons"]) == 1
    assert result.counts["skip_reasons"][0].endswith(NOT_TLS_REASON)


def test_r3_a_name_target_beside_a_mass_call_counts_its_skip(tmp_path):
    """r2 review S1: the name-target call site of _sequential in the mass path. The name's STARTTLS port answers "not a TLS
    server" under its pinned address (testssl writes $NODEIP:$PORT): skipped, counted once, beside two plain mass targets."""
    from test_stages import CDN, CDN_IP, TLS_SCOPE
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.4": {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "",
                                 "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.7": {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "",
                                 "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}},
        CDN_IP: {"ports": [{"port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "",
                            "scripts": {}, "cert_sha1": None}], "hostscripts": {}}}))
    single = []

    def handler(tool, args, log):
        if tool == "testssl-mass":
            for line in Path(args[args.index("--file") + 1]).read_text().splitlines():
                toks = line.split(" ")
                (tmp_path / toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
            return 0
        single.append(args[-1])
        (tmp_path / args[args.index("--jsonfile") + 1]).write_text(_rows(not_tls(f"{CDN_IP}:3306")))
        return 245
    guard = FakeGuard(tmp_path, handler=handler)
    ctx = make_ctx(tmp_path, guard, scope=TLS_SCOPE, names=((CDN, (CDN_IP,)),), tools=tool_infos("testssl"),
                   intensity=MASS)
    result = tls.run(ctx)
    assert single == [f"{CDN}:3306"] and result.counts["mode"] == "parallel"
    assert result.counts["checked"] == 2 and result.counts["failed"] == 0 and result.counts["skipped"] == 1
    assert result.counts["skip_reasons"] == [f"{CDN_IP}:3306 {NOT_TLS_REASON}"]


# --- 624d1 (§4.3): the QuietRefused race at the retry and the name single (via _sequential) -------------------

def test_the_retry_race_is_not_checked_quiet_and_never_a_failure(tmp_path):
    """A mark lands between the stage's filter and the retry's vet: the retried target reads "not
    checked" (why quiet), the stage goes on, and the retry is never counted as tried or failed."""
    quiet: set = set()
    tried: list[str] = []

    def wrap(guard):
        base = guard.handler
        state = {"done": False}

        def handler(tool, args, log):
            if not state["done"] and tool == "testssl" and args[-1] == ALT:
                state["done"] = True
                tried.append(args[-1])
                quiet.add("192.0.2.6")
                raise QuietRefused("192.0.2.6: the device is quiet: no further checks")
            return base(tool, args, log)
        guard.handler = handler
        return quiet

    result, _seen = judge(tmp_path, {ALT: KILLED_ROWS}, killed={ALT}, wrap=wrap)
    assert tried == [ALT]                                 # the batch timed out on it: one retry asked, refused
    assert result.state == "done", result
    assert "retried" not in result.counts and result.counts["failed"] == 0
    assert {"item": "192.0.2.6", "why": "quiet"} in (result.counts.get("not_checked") or [])


def test_a_name_singles_race_is_not_checked_quiet_and_the_mass_targets_go_on(tmp_path):
    """The name target is one testssl of its own (_sequential): its gate refusal is "not checked"
    (why quiet), never a retry, and the mass targets beside it are still checked."""
    from test_stages import CDN, CDN_IP, TLS_SCOPE
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.4": {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "",
                                 "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}},
        "192.0.2.7": {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "",
                                 "scripts": {"ssl-cert": "x"}, "cert_sha1": None}], "hostscripts": {}},
        CDN_IP: {"ports": [{"port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "",
                            "scripts": {}, "cert_sha1": None}], "hostscripts": {}}}))
    quiet: set = set()
    single: list[str] = []

    def handler(tool, args, log):
        if tool == "testssl-mass":
            for line in Path(args[args.index("--file") + 1]).read_text().splitlines():
                toks = line.split(" ")
                (tmp_path / toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
            return 0
        single.append(args[-1])
        quiet.add(CDN_IP)
        raise QuietRefused(f"{CDN_IP}: the device is quiet: no further checks")

    guard = FakeGuard(tmp_path, handler=handler)
    guard.quiet_set = lambda: frozenset(quiet)
    result = tls.run(make_ctx(tmp_path, guard, scope=TLS_SCOPE, names=((CDN, (CDN_IP,)),),
                              tools=tool_infos("testssl"), intensity=MASS))
    assert single == [f"{CDN}:3306"] and result.state == "done", result
    assert result.counts["checked"] == 2 and result.counts["failed"] == 0   # the two mass targets
    assert "retried" not in result.counts
    assert {"item": CDN_IP, "why": "quiet"} in (result.counts.get("not_checked") or [])


# --- SFH-9D ST6: "not a TLS server" when the TLS evidence cannot be read is a failure, never "no TLS" -------------------------
def _goes_bad_during_the_call(tmp_path, which):
    """`which` ("versions" or "httpx") becomes unreadable while testssl runs: versions.json not JSON any more, httpx.json a
    directory (read_text raises IsADirectoryError). The single target was found from that same file by targets()."""
    if which == "versions":
        (tmp_path / "versions.json").write_text("{not json")
    else:
        (tmp_path / "httpx.json").unlink()
        (tmp_path / "httpx.json").mkdir()


@pytest.mark.parametrize("which, target", [("versions", SNI), ("httpx", HTTPX)], ids=["versions-json", "httpx-json"])
def test_sfh9d_unreadable_tls_evidence_reads_not_tls_as_no_handshake(tmp_path, which, target):
    """SFH-9D ST6 (tls.py seen_as_tls): a single testssl answers rc 245 with its "doesn't seem to be a TLS/SSL enabled
    server" row, and the file that would say whether nmap or httpx saw TLS on that port cannot be read at that moment.
    Contract: the target is FAILED with NO_HANDSHAKE (counts failed 1, errors {NO_HANDSHAKE: 1}, skipped 0), never
    SKIPPED "this service did not offer TLS": evidence it cannot read is not evidence of no TLS (fail closed to the
    failed reading). A file bad from the start fails the stage in targets() before any call, so the case is a read that
    fails after targets() read the file; the fake testssl breaks it during its call."""
    ip, port = target.split(":")
    if which == "versions":
        (tmp_path / "versions.json").write_text(json.dumps({ip: {"ports": [
            {"port": int(port), "proto": "tcp", "service": "https", "product": "", "version": "", "scripts": {},
             "cert_sha1": None}], "hostscripts": {}}}))
    else:
        (tmp_path / "versions.json").write_text(json.dumps({ip: {"ports": [
            {"port": int(port), "proto": "tcp", "service": "http", "product": "", "version": "", "scripts": {},
             "cert_sha1": None}], "hostscripts": {}}}))
        (tmp_path / "httpx.json").write_text(json.dumps({"url": f"https://{target}", "host": ip, "port": port,
                                                         "scheme": "https", "status_code": 200}) + "\n")
    calls: list[str] = []

    def handler(tool, args, log):
        assert tool == "testssl", tool
        calls.append(args[-1])
        (tmp_path / args[args.index("--jsonfile") + 1]).write_text(_rows(not_tls(target)))
        _goes_bad_during_the_call(tmp_path, which)
        return 245
    guard = FakeGuard(tmp_path, handler=handler)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL, scope=SCOPE))
    assert calls == [target]
    assert (result.counts["failed"], result.counts["skipped"]) == (1, 0), result.counts
    assert result.counts["errors"] == {NO_HANDSHAKE: 1}


@pytest.mark.parametrize("which", ["versions", "httpx"], ids=["versions-json", "httpx-json"])
def test_sfh9d_mass_unreadable_tls_evidence_fails_every_not_tls_port_and_adds_no_retry(tmp_path, which):
    """SFH-9D ST6, the mass path: the batch answers "not a TLS server" for every target and the TLS evidence turns
    unreadable during the batch. Every non-STARTTLS target is FAILED NO_HANDSHAKE, never SKIPPED "did not offer TLS",
    and gets NO retry (the seen-as-TLS retry would add testssl calls the run made none of before); a STARTTLS target is
    skipped as before (its skip never read the evidence)."""
    seen_as_tls_run(tmp_path)
    guard, seen = play(tmp_path, {t: _rows(not_tls(t)) for t in ALL5})
    real = guard.handler

    def breaking(tool, args, logname):
        rc = real(tool, args, logname)
        if tool == "testssl-mass":
            _goes_bad_during_the_call(tmp_path, which)
        return rc
    guard.handler = breaking
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=MASS, scope=SCOPE))
    assert seen["retries"] == [] and "retried" not in result.counts
    assert result.counts["failed"] == 5 and result.counts["errors"] == {NO_HANDSHAKE: 5}, result.counts
    assert sorted(result.counts["skip_reasons"]) == sorted(f"{t} {NOT_TLS_REASON}" for t in (STARTTLS, STARTTLS_CERT))
