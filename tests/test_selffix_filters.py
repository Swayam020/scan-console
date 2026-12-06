"""NEXT 624b (§4.5, spec test 9.5): the quiet set and the stage filters.

`Guard.quiet` grows a set that only the classifier will fill (624c2); no gate reads it yet (624c1) and nothing in
production calls it. These tests are the filters' only caller: every address a stage would hand to a probe is checked
against the real `Guard.quiet_set()` before each call, so a quiet address is never probed by a filtered stage, and a
filter that cannot read the set makes no call at all (fail closed).

Seeded through the real Guard, as the spec requires: a Guard over the run's scope names the address with a vetted call
(`vet`), then `quiet()` marks it. The stage runs on a FakeGuard whose `quiet_set` is that real guard's snapshot; a
mid-stage mark (5b, and the tls retry case) is made by the handler itself through the same real guard.
"""
import json
import re
import shutil
from concurrent.futures import Future
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, tool_infos, xhost, xport
from scanengine import loginread
from scanengine.grammar import Ctx
from scanengine.guard import Guard
from scanengine.intensity import SCALE, TODAY, Intensity
from scanengine.pipeline import FILTERED_STAGES, NO_PROBE_STAGES, STAGE_ORDER, run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult, login, ports, smb, ssh, tls, versions, web
from test_hvcheck_step3_handoff import ESXI, HvGuard, PLAN, hand_off, runs
from test_stages import (CDN, CDN_IP, SEQUENTIAL, SSH_LOG, TESTSSL_JSON, name_tls_ctx,
                         naabu_then_nmap, nxc_plays, play_ssh_audit, play_testssl, ports_json,
                         versions_json)

CONFIG = Path(__file__).resolve().parents[1] / "config"
QUIET, OTHER = "192.0.2.2", "192.0.2.3"
TIMED = "192.0.2.4"
DEAD = "192.0.2.5"                     # the address a mid-stage mark lands on
INTERRUPTED = json.dumps([
    {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
    {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}])


@pytest.fixture(autouse=True)
def product_rules(tmp_path):
    """ports reads rules.yml from the run folder (its config_dir) for the signature ports; the stage cases use one
    run folder per variant, each given a copy by `sub_run`."""
    shutil.copy(CONFIG / "rules.yml", tmp_path / "rules.yml")


def sub_run(tmp_path, name):
    """One stage variant's run folder, with the rules.yml `make_ctx` (config_dir=run_dir) expects."""
    run = tmp_path / name
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")
    return run


def quiet_guard(tmp_path, ips, mark=True, run_dir=None):
    """The real Guard the spec seeds with: each address is named by a vetted call this run made (its scope allows it)
    and, unless `mark` is False, marked quiet. Returns the guard; its `quiet_set` is the snapshot a stage reads."""
    run = Path(run_dir) if run_dir is not None else tmp_path / "quiet-run"
    run.mkdir(parents=True, exist_ok=True)
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"),
              tmp_path / "quiet-audit.jsonl",
              {"nuclei": "/bin/true", "httpx": "/bin/true", "nmap": "/bin/true", "naabu": "/bin/true"},
              intensity=TODAY)
    for ip in ips:
        g.vet("httpx", ["-u", f"http://{ip}:80", "-json"])     # the run names the address
        if mark:
            g.quiet(ip, "no_answer")
    return g


class DeferredQuiet:
    """The stage's `quiet_set` for a mark that lands mid-stage: empty until the handler turns it on, then the real
    guard's snapshot (which the handler grew through the real `Guard.quiet`)."""

    def __init__(self, real):
        self.real, self.on = real, False

    def __call__(self):
        return self.real.quiet_set() if self.on else frozenset()


def guarded(fake, real):
    """A FakeGuard whose quiet set is the real guard's (instance attribute: no subclass needed)."""
    fake.quiet_set = real.quiet_set
    return fake


def row_in(result, ip):
    return {"item": ip, "why": "quiet"} in (result.counts.get("not_checked") or [])


def argv_mentions(guard, ip):
    return any(ip in str(a) for _tool, args in guard.calls for a in args)


def assert_never_probed(result, guard, ip):
    assert result.state in ("done", "partial"), result
    assert not argv_mentions(guard, ip)
    assert row_in(result, ip)


# --- 5a: one seeded case per stage of §4.5's table ----------------------------------------------------------------

def case_ports(tmp_path):
    # naabu then nmap on the open ports only
    d = sub_run(tmp_path, "ports-naabu")
    (d / "hosts.json").write_text(json.dumps([
        {"ip": QUIET, "mac": "", "seen_by": "tcp"}, {"ip": OTHER, "mac": "", "seen_by": "tcp"}]))
    xml = nmap_xml(xhost(OTHER, ports=xport(22, "ssh")))
    guard = guarded(naabu_then_nmap(d, [(OTHER, 22)], xml=xml), quiet_guard(tmp_path, [QUIET]))
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert_never_probed(result, guard, QUIET)
    assert OTHER in (d / "ports.json").read_text() and QUIET not in (d / "ports.json").read_text()
    # the nmap-only path (no naabu): one call over the live hosts, the extra call over the rest
    d = sub_run(tmp_path, "ports-nmap")
    (d / "hosts.json").write_text(json.dumps([
        {"ip": QUIET, "mac": "", "seen_by": "tcp"}, {"ip": OTHER, "mac": "", "seen_by": "tcp"}]))
    guard = guarded(naabu_then_nmap(d, None, xml=xml), quiet_guard(tmp_path, [QUIET]))
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000}, tools=tool_infos("nmap")))
    assert_never_probed(result, guard, QUIET)
    assert OTHER in (d / "ports.json").read_text() and QUIET not in (d / "ports.json").read_text()


def case_versions(tmp_path):
    def handler(run_dir):
        def play(tool, args, log):
            assert tool == "nmap"
            out = args[args.index("-oX") + 1]
            hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
            path = run_dir / out
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(nmap_xml(*[xhost(h, ports=xport(445, "microsoft-ds")) for h in hosts]))
            return 0
        return play

    for name, intensity in (("today", TODAY), ("scale", SCALE)):
        d = sub_run(tmp_path, f"versions-{name}")
        ports_json(d, {QUIET: [445], OTHER: [445]})
        guard = guarded(FakeGuard(d, handler=handler(d)), quiet_guard(tmp_path, [QUIET]))
        result = versions.run(make_ctx(d, guard, tools=tool_infos("nmap"), intensity=intensity))
        assert_never_probed(result, guard, QUIET)
        assert OTHER in (d / "versions.json").read_text()


def case_smb(tmp_path):
    d = sub_run(tmp_path, "smb")
    ports_json(d, {QUIET: [445], OTHER: [445]})
    guard = guarded(nxc_plays(d), quiet_guard(tmp_path, [QUIET]))
    result = smb.run(make_ctx(d, guard, tools=tool_infos("nxc")))
    assert result.state == "done", result
    assert not argv_mentions(guard, QUIET) and OTHER in guard.calls[0][1]
    assert row_in(result, QUIET)


def web_handler(run_dir):
    def play(tool, args, log):
        if tool == "httpx":
            out = args[args.index("-o") + 1]
            urls = [args[i + 1] for i, a in enumerate(args) if a == "-u"]
            rows = []
            for url in urls:
                parts = urlsplit(url)
                rows.append({"url": url, "host": parts.hostname, "port": str(parts.port),
                             "scheme": parts.scheme, "status_code": 200, "title": "",
                             "webserver": "nginx", "tech": [],
                             "hash": {"body_sha256": "a" * 64},
                             "header": {"content_type": "text/html"}})
            (run_dir / out).write_text("".join(json.dumps(r) + "\n" for r in rows))
        else:
            assert tool == "nuclei"
            (run_dir / args[args.index("-jle") + 1]).write_text("")
        return 0
    return play


def case_web(tmp_path):
    for name, intensity in (("today", TODAY), ("scale", SCALE)):
        d = sub_run(tmp_path, f"web-{name}")
        versions_json(d, {QUIET: [(80, "http", False)], OTHER: [(80, "http", False)]})
        guard = guarded(FakeGuard(d, handler=web_handler(d)), quiet_guard(tmp_path, [QUIET]))
        result = web.run(make_ctx(d, guard, profile={"nuclei": True},
                                  tools=tool_infos("nuclei", "httpx"), intensity=intensity))
        assert result.state == "done", result
        assert not argv_mentions(guard, QUIET)
        assert any(f"http://{OTHER}:80" in args for tool, args in guard.calls if tool == "httpx")
        assert row_in(result, QUIET)


def login_row(ip):
    return {"url": f"http://{ip}:80/", "host": ip, "port": "80", "scheme": "http",
            "status_code": 200, "title": "", "webserver": "testcam", "tech": [],
            "hash": {"body_sha256": "a" * 64}, "header": {"content_type": "text/html"}}


def case_login(tmp_path):
    d = sub_run(tmp_path, "login")
    (d / "httpx.json").write_text("".join(json.dumps(login_row(ip)) + "\n" for ip in (QUIET, OTHER)))
    guard = guarded(FakeGuard(d), quiet_guard(tmp_path, [QUIET]))
    guard.login_table = {"rows": [{"maker": "testcam", "user": "u", "password": "p", "ports": [80],
                                   "sha": "a" * 12}], "errors": [], "table_sha256": "b" * 64}
    asked = []
    guard.loginread = lambda ip, port, scheme, row: (asked.append(ip) or (None, "unknown"))
    ctx = make_ctx(d, guard)
    ctx.login_read = True
    result = login.run(ctx)
    assert result.state == "done"
    assert asked == [OTHER]
    assert row_in(result, QUIET)
    entries = json.loads((d / "login.json").read_text())["entries"]
    assert any(e["id"] == QUIET and e["verdict"] == "skipped" and e["why"] == "quiet"
               for e in entries)


def case_tls(tmp_path):
    # the target table, sequential: one testssl per target
    d = sub_run(tmp_path, "tls-seq")
    versions_json(d, {QUIET: [(443, "https", True)], OTHER: [(443, "https", True)]})
    guard = guarded(play_testssl(d), quiet_guard(tmp_path, [QUIET]))
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert_never_probed(result, guard, QUIET)
    assert [args[-1] for _t, args in guard.calls] == [f"{OTHER}:443"]
    # a name target's own single call: the address behind the name is quiet, so the name is never asked
    d = sub_run(tmp_path, "tls-name")
    versions_json(d, {CDN_IP: [(443, "https", True)]})
    guard = guarded(FakeGuard(d), quiet_guard(tmp_path, [CDN_IP]))
    result = tls.run(name_tls_ctx(d, guard, ((CDN, (CDN_IP,)),), intensity=SEQUENTIAL))
    assert result.state == "done" and guard.calls == []
    assert row_in(result, CDN_IP)
    # the retry single: the mark lands during the mass call, so the stage sees it again before the retry
    d = sub_run(tmp_path, "tls-retry")
    versions_json(d, {TIMED: [(443, "https", True)], OTHER: [(8443, "https", True)]})
    real = quiet_guard(tmp_path, [TIMED], mark=False)
    state = DeferredQuiet(real)

    def handler(tool, args, log):
        assert tool == "testssl-mass"
        path = Path(args[args.index("--file") + 1])
        for line in path.read_text().splitlines():
            toks = line.split(" ")
            Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {toks[-1]}\n")
            Path(toks[toks.index("--jsonfile") + 1]).write_text(
                INTERRUPTED if toks[-1] == f"{TIMED}:443" else TESTSSL_JSON)
        real.quiet(TIMED, "no_answer")      # the mark lands mid-stage, through the real Guard
        state.on = True
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=TODAY))
    assert result.state == "done", result
    assert not [a for t, a in guard.calls if t == "testssl" and a[-1] == f"{TIMED}:443"]   # no retry
    assert row_in(result, TIMED)


def case_ssh(tmp_path):
    d = sub_run(tmp_path, "ssh")
    ports_json(d, {QUIET: [22], OTHER: [22]})
    guard = guarded(play_ssh_audit(d), quiet_guard(tmp_path, [QUIET]))
    result = ssh.run(make_ctx(d, guard, tools=tool_infos("ssh-audit")))
    assert_never_probed(result, guard, QUIET)
    assert [args[-1] for _t, args in guard.calls] == [OTHER]


def case_hv_reads(tmp_path):
    guard = HvGuard(runs(tmp_path), PLAN)
    guard.quiet_set = quiet_guard(tmp_path, [ESXI]).quiet_set
    state, ctx, stage, blocked = hand_off(tmp_path, guard)
    assert blocked is None
    assert ESXI in state.auto_fragile                    # no read: the device stays fragile
    assert state.hypervisor[ESXI]["verdict"] == "kept" and state.hypervisor[ESXI]["why"] == "quiet"
    read_ips = [ev[1] for ev in guard.events if isinstance(ev, tuple) and ev[0] == "read"]
    assert ESXI not in read_ips and read_ips            # every other device was read
    assert {"item": ESXI, "why": "quiet"} in (stage.counts.get("not_checked") or [])


CASES = {"ports": case_ports, "versions": case_versions, "smb": case_smb, "web": case_web,
         "login": case_login, "tls": case_tls, "ssh": case_ssh, "hv-reads": case_hv_reads}


def test_5a_dispatch_covers_every_filtered_stage_and_the_hv_reads():
    """m5d/r3-m4: a stage added to STAGE_ORDER with no filter turns this red; discover has no filter (5d)."""
    assert set(CASES) == (set(FILTERED_STAGES) - {"discover"}) | {"hv-reads"}
    assert set(STAGE_ORDER) - set(NO_PROBE_STAGES) <= set(FILTERED_STAGES)


@pytest.mark.parametrize("stage", sorted(CASES))
def test_5a_a_seeded_quiet_address_is_left_out_of_every_call(tmp_path, stage):
    CASES[stage](tmp_path)


def test_5a_versions_rechecks_each_per_host_job(tmp_path):
    """§4.5 versions row ("and each per-host job"): the table's read happens once, before the pool; a mark that
    lands after it is caught by each job's own read — that job makes no call and is recorded not checked."""
    d = sub_run(tmp_path, "versions-jobs")
    ports_json(d, {QUIET: [445], OTHER: [445]})
    real = quiet_guard(tmp_path, [QUIET])
    reads = []

    def after_table_read():
        reads.append(1)
        return frozenset() if len(reads) == 1 else real.quiet_set()

    def handler(tool, args, log):
        assert tool == "nmap"
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        path = d / out
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(nmap_xml(*[xhost(h, ports=xport(445, "microsoft-ds")) for h in hosts]))
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = after_table_read              # empty for the table's read, the real set for the jobs
    result = versions.run(make_ctx(d, guard, tools=tool_infos("nmap"), intensity=SCALE))
    assert result.state in ("done", "partial"), result
    assert not any(QUIET in str(a) for _t, args in guard.calls for a in args)
    assert OTHER in (d / "versions.json").read_text() and QUIET not in (d / "versions.json").read_text()
    assert row_in(result, QUIET)


def test_5a_versions_stop_counts_a_filtered_job_as_not_checked(tmp_path):
    """§4.5 versions row, Stop path: a job filtered before its call is neither failed nor unfinished."""
    d = sub_run(tmp_path, "versions-stop")
    ctx = make_ctx(d, FakeGuard(d))
    out = d / "versions"
    out.mkdir()
    done = Future()
    done.set_result(versions.QUIET_SKIP)
    counts = versions._keep_finished(ctx, out, [QUIET], [done])
    assert counts["probed"] == 0 and counts["failed"] == [] and counts["not_finished"] == []
    assert counts["quiet_skipped"] == 1


# --- 5b: a mark landing between two targets of one address ---------------------------------------------------------

def test_5b_ssh_filters_a_mark_between_two_targets_in_the_loop(tmp_path):
    d = sub_run(tmp_path, "ssh-5b")
    ports_json(d, {})
    versions_json(d, {DEAD: [(22, "ssh", False), (2222, "ssh", False)]})
    real = quiet_guard(tmp_path, [DEAD], mark=False)
    state = DeferredQuiet(real)
    asked = []

    def handler(tool, args, log):
        asked.append(args[-1])
        (d / log).write_text(SSH_LOG)
        if len(asked) == 1:                 # the mark lands between the address's two targets
            real.quiet(DEAD, "no_answer")
            state.on = True
        return 3

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ssh.run(make_ctx(d, guard, tools=tool_infos("ssh-audit")))
    assert asked == [DEAD]                  # the 22 call; 2222 is filtered in the loop, never refused
    assert result.state == "done"
    assert result.counts["targets"] == 2 and result.counts["checked"] == 1
    assert {"item": DEAD, "why": "quiet"} in result.counts["not_checked"]


# --- 5c: the structural invariant ----------------------------------------------------------------------------------

def test_5c_stage_order_minus_no_probe_stages_is_a_subset_of_filtered_stages():
    assert set(STAGE_ORDER) - set(NO_PROBE_STAGES) <= set(FILTERED_STAGES)
    assert set(NO_PROBE_STAGES) <= set(STAGE_ORDER)
    assert "wazuh" not in FILTERED_STAGES     # it reads the SIEM, never a scanned host


# --- 5d: the quiet set is empty when discover starts ----------------------------------------------------------------

def test_5d_the_quiet_set_is_empty_when_discover_starts(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text("[]")
    (run / "ports.json").write_text("{}")
    real = quiet_guard(tmp_path, [], run_dir=run)
    seen = {}

    def discover_stub(ctx):
        seen["quiet"] = ctx.guard.quiet_set()
        return StageResult("done")

    state = RunState(id="20261206_120000", range="192.0.2.0/24", profile="standard",
                     started="2026-12-06T12:00:00+05:30", scanner_ip="192.0.2.6",
                     privileged=False, stages={"discover": StageState(), "analyse": StageState()})
    run_pipeline(state, make_ctx(run, guard=real), {}, {"discover": discover_stub})
    assert seen["quiet"] == frozenset()   # the first stage: nothing has marked anything yet
