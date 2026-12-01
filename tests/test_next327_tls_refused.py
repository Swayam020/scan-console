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
from scanengine.intensity import Intensity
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
    assert exact == {"targets": 5, "round_sizes": [2], "named": 0}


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


def judge(tmp_path, bodies, **kw):
    versions(tmp_path, {"192.0.2.5": [(3306, "mysql", "MySQL")], "192.0.2.6": [(7070, "realserver", "")],
                        "192.0.2.7": [(443, "https", "nginx")]})
    (tmp_path / "versions.json").write_text((tmp_path / "versions.json").read_text().replace(
        '"service": "realserver", "product": "", "version": "", "scripts": {}',
        '"service": "realserver", "product": "", "version": "", "scripts": {"ssl-cert": "x"}'))
    guard, seen = play(tmp_path, bodies, **kw)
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
