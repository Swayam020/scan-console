"""NEXT 327 (1 Dec office QA): the TLS step said "timed out" on three targets that never timed out.

Commit 1, a database that refused this computer: nmap -sV already read the MySQL/MariaDB answer "Host ... is not allowed to
connect" and tagged it `unauthorized` (nmap-service-probes: `i/unauthorized/`, the last word of versions.json "product").
Such a server sends an error packet, never a handshake, so `testssl --starttls mysql` cannot test it. The target is skipped
before any call, with a plain reason; nothing else changes. The skip only ever removes a call.

Fakes only (FakeGuard, documentation addresses); no testssl, no network."""
import json
from pathlib import Path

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
