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
import threading
import time
from concurrent.futures import Future
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, tool_infos, xhost, xport
from scanengine import guard as guard_mod
from scanengine import loginread
from scanengine.grammar import Ctx
from scanengine.guard import Guard, QuietRefused, Stopped
from scanengine.intensity import SCALE, TODAY, Intensity
from scanengine.pipeline import FILTERED_STAGES, NO_PROBE_STAGES, STAGE_ORDER, run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import (StageResult, fragile, login, ports, smb, ssh, tls, versions, web, winreg,
                              without_quiet)
from test_hvcheck_step3_handoff import ESXI, HvGuard, PLAN, hand_off, runs
from test_fragile_stage import spy
from test_next343_t7b_door import FW, PAN, PAN2, build, make, wire, wire_calls  # noqa: F401  (the fragile world; `wire` is its fixture)
from test_stage_winreg import (creds as winreg_creds, engagement, make_stage as winreg_stage,
                               plant_ports, ran as winreg_ran, reading, record)
from test_stages import (CDN, CDN_IP, NAME, SEQUENTIAL, SSH_LOG, TESTSSL_JSON, name_tls_ctx,
                         name_web_ctx, naabu_then_nmap, nxc_plays, play_ssh_audit, play_testssl,
                         ports_json, versions_json)

CONFIG = Path(__file__).resolve().parents[1] / "config"
QUIET, OTHER = "192.0.2.2", "192.0.2.3"
THIRD = "192.0.2.7"                    # a second non-quiet target: the mass path needs two
TIMED = "192.0.2.4"
DEAD = "192.0.2.5"                     # the address a mid-stage mark lands on
LATE = "192.0.2.9"                     # the address a mark lands on after winreg's first host call
INTERRUPTED = json.dumps([
    {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
    {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}])
ONE_AT_A_TIME = replace(TODAY, fragile_devices_parallel=1)     # the fragile world's fake clock: one device at a time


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


def winreg_secret(tmp_path, name):
    p = tmp_path / name
    p.write_text("winreg-planted-pw\n", encoding="utf-8")     # pragma: allowlist secret
    p.chmod(0o600)
    return p


def case_winreg(tmp_path):
    # seeded quiet: left out of every reader call, recorded not checked, the other host still read
    d = sub_run(tmp_path, "winreg-seeded")
    plant_ports(d, QUIET, OTHER)
    guard = guarded(FakeGuard(d, handler=reading(d, {OTHER: record(OTHER)})),
                    quiet_guard(tmp_path, [QUIET]))
    ctx = winreg_stage(d, guard, creds=winreg_creds(winreg_secret(tmp_path, "winreg-seed")),
                       eng=engagement(f"{QUIET}/32", f"{OTHER}/32"))
    result = winreg_ran(ctx)
    assert_never_probed(result, guard, QUIET)
    assert argv_mentions(guard, OTHER)


def test_winreg_marks_a_host_quiet_after_the_first_host_call(tmp_path):
    """§4.5: a mark that lands during the first host's call is caught by the per-host re-read: the second
    host makes no call, is a not_checked quiet row, counts no failure, and the stage is done."""
    d = sub_run(tmp_path, "winreg-late")
    plant_ports(d, OTHER, LATE)
    real = quiet_guard(tmp_path, [LATE], mark=False)
    state = DeferredQuiet(real)

    def handler(tool, args, log_name):
        ip = args[args.index("--target") + 1]
        if ip == OTHER:                       # the mark lands mid-stage, through the real Guard
            real.quiet(LATE, "no_answer")
            state.on = True
        (d / args[args.index("--out") + 1]).write_text(json.dumps(record(ip)), encoding="utf-8")
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    ctx = winreg_stage(d, guard, creds=winreg_creds(winreg_secret(tmp_path, "winreg-late-secret")),
                       eng=engagement(f"{OTHER}/32", f"{LATE}/32"))
    result = winreg_ran(ctx)
    assert result.state == "done", result
    assert not argv_mentions(guard, LATE) and argv_mentions(guard, OTHER)
    assert row_in(result, LATE)
    assert not [k for k in result.counts if k.startswith("failed_")]


def test_winreg_quiet_mid_loop_is_neither_attempted_nor_in_the_reason(tmp_path):
    """N1 (623b quiet review): `attempted` and the "N of M hosts not read" reason name only hosts
    actually tried. A host the per-host re-read finds quiet after the first call is a not_checked
    row: it is never called, never counted as attempted, and never part of the reason's M (the
    stage-start filter already leaves its hosts out of both)."""
    d = sub_run(tmp_path, "winreg-mid-quiet")
    plant_ports(d, OTHER, LATE)
    real = quiet_guard(tmp_path, [LATE], mark=False)
    state = DeferredQuiet(real)

    def handler(tool, args, log_name):
        ip = args[args.index("--target") + 1]
        if ip == OTHER:                       # the mark lands mid-stage, through the real Guard
            real.quiet(LATE, "no_answer")
            state.on = True
        failed = ip == OTHER
        (d / args[args.index("--out") + 1]).write_text(json.dumps(record(
            ip, ok=not failed, error="auth-failed" if failed else None,
            started=False)), encoding="utf-8")
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    ctx = winreg_stage(d, guard, creds=winreg_creds(winreg_secret(tmp_path, "winreg-mid-secret")),
                       eng=engagement(f"{OTHER}/32", f"{LATE}/32"))
    result = winreg_ran(ctx)
    assert result.state == "done", result
    assert not argv_mentions(guard, LATE) and argv_mentions(guard, OTHER)
    assert row_in(result, LATE)
    assert result.counts["attempted"] == 1
    assert result.reason == "1 of 1 hosts not read (auth-failed: 1)"


def test_winreg_gate_refusal_is_a_quiet_row_and_the_next_host_is_called(tmp_path):
    """§4.5/§5: quiet_set reads empty before every call, but the gate refuses one host with QuietRefused.
    That host is a not_checked quiet row, never "timeout" or a failed host, and the next host is called."""
    refused, after = "192.0.2.8", LATE

    class GateGuard(FakeGuard):
        def call(self, tool, args, log_name, timeout=None, *, exclusive=False, env_extra=None):
            if args[args.index("--target") + 1] == refused:
                raise QuietRefused(f"{refused}: the device is quiet: no further checks")
            return super().call(tool, args, log_name, timeout,
                                exclusive=exclusive, env_extra=env_extra)

    d = sub_run(tmp_path, "winreg-gate")
    plant_ports(d, OTHER, refused, after)
    guard = GateGuard(d, handler=reading(d, {OTHER: record(OTHER), after: record(after)}))
    assert guard.quiet_set() == frozenset()          # both reads see an empty, readable set
    ctx = winreg_stage(d, guard, creds=winreg_creds(winreg_secret(tmp_path, "winreg-gate-secret")),
                       eng=engagement(f"{OTHER}/32", f"{refused}/32", f"{after}/32"))
    result = winreg_ran(ctx)
    assert result.state == "done", result
    assert result.counts["attempted"] == 2           # the gate's quiet refusal is never attempted (A4-n)
    assert not argv_mentions(guard, refused)
    assert argv_mentions(guard, OTHER) and argv_mentions(guard, after)   # the stage went on
    assert row_in(result, refused)
    assert result.counts.get("failed_timeout") is None
    assert not [k for k in result.counts if k.startswith("failed_")]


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


def case_fragile(tmp_path):
    """NEXT 343 T8 (B1(A)): the fragile stage's devices come from the guard's tier plan, so the filter removes a
    whole device: a quiet device gets no door call at all (no light read, baseline, template call or final check), its
    record says why quiet, and every other planned device still runs. A plan device is seeded through the real Guard,
    as the other cases seed their addresses."""
    g = wire_calls(make(tmp_path))
    build(g)
    seeded = quiet_guard(tmp_path, [PAN2])                    # the run names the address, then marks it quiet
    g.quiet_set = seeded.quiet_set                            # the stage reads the real guard's grow-only set
    with pytest.MonkeyPatch.context() as mp:
        calls = spy(g, mp)
        result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    assert not [c for c in calls if PAN2 in c[1:]]            # no door ever sees the quiet device
    assert any(c[0] == "lightread" and c[1] == PAN for c in calls)   # every other device is still read
    assert row_in(result, PAN2)
    device = next(d for d in result.counts[fragile.RECORD]["devices"] if PAN2 in d["ips"])
    assert device["steps_run"] == [] and device["step_log"] == []
    assert any(s["reason"] == "quiet" for s in device["steps_skipped"])


CASES = {"ports": case_ports, "versions": case_versions, "smb": case_smb, "web": case_web,
         "login": case_login, "tls": case_tls, "ssh": case_ssh, "fragile": case_fragile, "winreg": case_winreg,
         "hv-reads": case_hv_reads}


def test_5a_dispatch_covers_every_filtered_stage_and_the_hv_reads():
    """m5d/r3-m4: a stage added to STAGE_ORDER with no filter turns this red; discover has no filter (5d)."""
    assert set(CASES) == (set(FILTERED_STAGES) - {"discover"}) | {"hv-reads"}
    assert set(STAGE_ORDER) - set(NO_PROBE_STAGES) <= set(FILTERED_STAGES)


@pytest.mark.parametrize("stage", sorted(CASES))
def test_5a_a_seeded_quiet_address_is_left_out_of_every_call(tmp_path, request, stage):
    if stage == "fragile":
        request.getfixturevalue("wire")           # the real-Guard fragile world (FRAGILE_TIERS_ON, fake wire)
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


def test_5b_fragile_filters_a_mark_after_the_first_devices_read(tmp_path, wire, monkeypatch):
    """§4.5 fragile row: the re-read before each device's first step catches a mark that lands after another device
    started (one device at a time, longest first): the marked device gets no door call and is recorded quiet."""
    g = wire_calls(make(tmp_path))
    build(g)
    seeded = quiet_guard(tmp_path, [PAN2], mark=False)        # named, not quiet yet
    g.quiet_set = seeded.quiet_set
    real_read = guard_mod.lightwire.read
    marked = []

    def read(ip, port, kind, **kw):
        answer = real_read(ip, port, kind, **kw)
        if not marked:
            marked.append(ip)
            seeded.quiet(PAN2, "no_answer")                    # the mark lands during the first device's first read
        return answer

    monkeypatch.setattr(guard_mod.lightwire, "read", read)
    calls = spy(g, monkeypatch)
    result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    assert marked and marked[0] != PAN2                        # PAN is read first, then the mark lands
    assert not [c for c in calls if PAN2 in c[1:]]             # caught by the per-device re-read, never refused
    assert any(c[0] == "lightread" and c[1] == PAN for c in calls)
    assert row_in(result, PAN2)


def test_5b_fragile_a_device_with_two_addresses_and_a_quiet_second_is_left_out(tmp_path, wire):
    """M1 (main's rule, pipeline.py:775-780): a device is quiet when ANY of its addresses is. PAN and PAN2 share a MAC,
    so the plan groups them into one device whose SECOND address is quiet: the device gets no door call at all, every
    one of its addresses is a quiet row, and the other devices still run."""
    g = wire_calls(make(tmp_path))
    hosts_path = tmp_path / "run" / "hosts.json"
    hosts = json.loads(hosts_path.read_text())
    shared = next(h["mac"] for h in hosts if h["ip"] == PAN)
    for h in hosts:
        if h["ip"] == PAN2:
            h["mac"] = shared                                  # inventory.build groups one MAC into one device
    hosts_path.write_text(json.dumps(hosts))
    build(g)
    entry = next(e for e in g.tier_record()["devices"] if len(e["ips"]) == 2)
    assert tuple(entry["ips"]) == (PAN, PAN2)                  # the plan's order: the SECOND address is quiet
    seeded = quiet_guard(tmp_path, [PAN2])
    g.quiet_set = seeded.quiet_set
    with pytest.MonkeyPatch.context() as mp:
        calls = spy(g, mp)
        result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    assert not [c for c in calls if PAN in c[1:] or PAN2 in c[1:]]   # no light read, baseline or tier call
    assert row_in(result, PAN) and row_in(result, PAN2)        # a row for every address of the quiet device
    device = next(d for d in result.counts[fragile.RECORD]["devices"] if set(d["ips"]) == {PAN, PAN2})
    assert device["steps_run"] == [] and device["step_log"] == []
    assert any(s["reason"] == "quiet" for s in device["steps_skipped"])
    assert any(s["step"] == "every probe" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert any(c[0] == "lightread" and c[1] == FW for c in calls)    # the other devices still run


def test_5b_fragile_a_final_check_owed_before_a_mark_still_runs(tmp_path, wire, monkeypatch):
    """B1(A)/M2: PAN gets two template steps (select split below), so the mark lands mid-loop, after its first call:
    the second step is skipped quiet and the final check owed for the first still runs (a regression that dropped it
    on that path fails here)."""
    g = wire_calls(make(tmp_path))
    build(g)
    seeded = quiet_guard(tmp_path, [PAN], mark=False)         # named, not quiet yet
    g.quiet_set = seeded.quiet_set
    real_select = fragile.tierselect.select

    def split(entries, **kw):                                  # two single-template steps instead of one two-path call
        return [[e] for batch in real_select(entries, **kw) for e in batch]
    monkeypatch.setattr(fragile.tierselect, "select", split)
    real = g.tiernuclei
    seen = []

    def tiernuclei(ip, port, paths):
        out = real(ip, port, paths)
        seen.append(ip)
        if ip == PAN and seen.count(PAN) == 1:
            seeded.quiet(PAN, "no_answer")                     # the mark lands after PAN's first template call
        return out

    monkeypatch.setattr(g, "tiernuclei", tiernuclei)
    calls = spy(g, monkeypatch)
    result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    assert len([c for c in calls if c[0] == "tiernuclei" and c[1] == PAN]) == 1   # the second step never went out
    device = next(d for d in result.counts[fragile.RECORD]["devices"] if PAN in d["ips"])
    assert any(s["step"] == "templates" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert any(c[0] == "final_check" and c[1] == PAN for c in calls)   # owed, so it still runs


def test_5b_fragile_a_tier_gate_quiet_refusal_is_recorded_quiet(tmp_path, wire, monkeypatch):
    """DO 2 / B1: the stage's own re-reads see an empty set (the mark landed between a re-read and the call), so only
    the guard's tier gate can stop it: its QuietRefused is recorded "not checked: quiet", never "refused: ...", the
    address is in counts not_checked, and the device asked AFTER it (PAN2) still runs; the stage does not fail."""
    g = wire_calls(make(tmp_path))
    build(g)
    assert g.quiet_set() == frozenset()                       # nothing for the stage filter to catch: the gate refuses
    refusal = QuietRefused(f"quiet: {PAN} was marked after the stage's re-read")
    calls = spy(g, monkeypatch,
                fail=lambda name, a: refusal if name == "tiernuclei" and a and a[0] == PAN else None)
    result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    device = next(d for d in result.counts[fragile.RECORD]["devices"] if PAN in d["ips"])
    assert any(s["step"] == "templates" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert not [s for s in device["steps_skipped"] if str(s["reason"]).startswith("refused")]
    assert row_in(result, PAN)
    refused_at = next(i for i, c in enumerate(calls) if c[0] == "tiernuclei" and c[1] == PAN)
    assert any(c[0] == "tiernuclei" and c[1] == PAN2 for c in calls[refused_at + 1:])   # asked after the refusal


def test_5b_fragile_a_baseline_quiet_refusal_is_recorded_quiet(tmp_path, wire, monkeypatch):
    """DO 2 / B1: a baseline gate QuietRefused is the same race: the device's baseline and template steps are recorded
    quiet, never "refused", its address is in not_checked, and the device asked AFTER it (PAN2) still runs; the stage
    does not fail."""
    g = wire_calls(make(tmp_path))
    build(g)
    assert g.quiet_set() == frozenset()                       # nothing for the stage filter to catch: the gate refuses
    refusal = QuietRefused(f"quiet: {PAN} was marked after the stage's re-read")
    calls = spy(g, monkeypatch,
                fail=lambda name, a: refusal if name == "baseline" and a and a[0] == PAN else None)
    result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    device = next(d for d in result.counts[fragile.RECORD]["devices"] if PAN in d["ips"])
    assert any(s["step"] == "baseline" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert any(s["step"] == "template steps" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert not [s for s in device["steps_skipped"] if str(s["reason"]).startswith("refused")]
    assert row_in(result, PAN)
    refused_at = next(i for i, c in enumerate(calls) if c[0] == "baseline" and c[1] == PAN)
    assert any(c[0] == "baseline" and c[1] == PAN2 for c in calls[refused_at + 1:])     # asked after the refusal


@pytest.mark.parametrize("broken", ["raises", "absent"], ids=["reader-raises", "no-reader"])
def test_5b_fragile_fails_closed_when_the_quiet_set_cannot_be_read(tmp_path, wire, broken):
    """m1(a)/(b): a quiet set that cannot be read (a reader that raises, or none at all, so quiet_snapshot gives
    None) leaves EVERY planned device out: not one door is called, every planned address is a quiet row, and the
    stage is done."""
    g = wire_calls(make(tmp_path))
    build(g)
    if broken == "raises":
        def unreadable():
            raise OSError("quiet set unreadable")
        g.quiet_set = unreadable
    else:
        g.quiet_set = None                                 # quiet_snapshot's `getattr(..., None)` finds no reader
    planned = {ips: reads for ips, reads in g.tier_reads().items() if reads}   # every device this stage would probe
    assert planned
    with pytest.MonkeyPatch.context() as mp:
        calls = spy(g, mp)
        result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    assert calls == []                                     # fail closed: not one door was called
    for ips in planned:
        for ip in ips:
            assert row_in(result, ip), ip
        device = next(d for d in result.counts[fragile.RECORD]["devices"] if tuple(d["ips"]) == ips)
        assert device["steps_run"] == [] and device["step_log"] == []
        assert any(s["step"] == "every probe" and s["reason"] == "quiet" for s in device["steps_skipped"])


def test_5b_fragile_fails_closed_when_the_quiet_set_stops_being_readable(tmp_path, wire):
    """m1(c): the stage-start read and the first step's re-read work (empty set), then every later read raises: the
    first light read goes out, the device's remaining steps are skipped quiet, and no further door is called."""
    g = wire_calls(make(tmp_path))
    build(g)
    reads = []

    def reader():
        reads.append(1)
        if len(reads) > 2:
            raise OSError("quiet set unreadable")
        return frozenset()
    g.quiet_set = reader
    with pytest.MonkeyPatch.context() as mp:
        calls = spy(g, mp)
        result = fragile.run(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope, intensity=ONE_AT_A_TIME))
    assert result.state == "done", result.reason
    assert calls == [("lightread", PAN, 22, "ssh")]        # one read went out; every later re-read failed closed
    device = next(d for d in result.counts[fragile.RECORD]["devices"] if PAN in d["ips"])
    assert any(s["step"] == "light reads" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert any(s["step"] == "deep steps" and s["reason"] == "quiet" for s in device["steps_skipped"])
    assert row_in(result, PAN)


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


# --- Round 2: review 9132548d r1 (must-fix 1-5) and nits 7-13 ------------------------------------------------------
# Must-fix 1: an unreadable quiet set (the reader raises, or there is no reader at all) leaves EVERY address out, at the
# stage-start filter and at every per-call re-read, and each left-out address is recorded. A mutant that turns "cannot
# read" into "none quiet" must fail one of these.

def boom():
    """A quiet set that cannot be read."""
    raise RuntimeError("the quiet set could not be read")


UNREADABLE = {"raises": boom, "missing": None}


def login_table(guard):
    """The pinned default-login table and a door that records who it asked (case_login's shape)."""
    asked = []
    guard.login_table = {"rows": [{"maker": "testcam", "user": "u", "password": "p", "ports": [80],
                                   "sha": "a" * 12}], "errors": [], "table_sha256": "b" * 64}
    guard.loginread = lambda ip, port, scheme, row: (asked.append(ip) or (None, "unknown"))
    return asked


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_ports_a_set_that_cannot_be_read_makes_no_call(tmp_path, how):
    d = sub_run(tmp_path, "p1-ports")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    guard = naabu_then_nmap(d, [(OTHER, 22)], xml=nmap_xml(xhost(OTHER, ports=xport(22, "ssh"))))
    guard.quiet_set = UNREADABLE[how]
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_must_fix_1_versions_a_set_that_cannot_be_read_makes_no_call(tmp_path, how, intensity):
    d = sub_run(tmp_path, "p1-versions")
    ports_json(d, {QUIET: [445], OTHER: [445]})
    guard = FakeGuard(d)
    guard.quiet_set = UNREADABLE[how]
    result = versions.run(make_ctx(d, guard, tools=tool_infos("nmap"), intensity=intensity))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_smb_a_set_that_cannot_be_read_makes_no_call(tmp_path, how):
    d = sub_run(tmp_path, "p1-smb")
    ports_json(d, {QUIET: [445], OTHER: [445]})
    guard = nxc_plays(d)
    guard.quiet_set = UNREADABLE[how]
    result = smb.run(make_ctx(d, guard, tools=tool_infos("nxc")))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_must_fix_1_web_a_set_that_cannot_be_read_makes_no_call(tmp_path, how, intensity):
    d = sub_run(tmp_path, "p1-web")
    versions_json(d, {QUIET: [(80, "http", False)], OTHER: [(80, "http", False)]})
    guard = FakeGuard(d, handler=web_handler(d))
    guard.quiet_set = UNREADABLE[how]
    result = web.run(make_ctx(d, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei", "httpx"), intensity=intensity))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_web_names_a_set_that_cannot_be_read_makes_no_call(tmp_path, how):
    d = sub_run(tmp_path, "p1-web-names")
    versions_json(d, {"192.0.2.3": [(443, "https", True)],
                      "192.0.2.4": [(443, "https", True)]})
    guard = FakeGuard(d, handler=web_handler(d))
    guard.quiet_set = UNREADABLE[how]
    result = web.run(name_web_ctx(d, guard, ((NAME, ("192.0.2.3",)),)))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, "192.0.2.3") and row_in(result, "192.0.2.4")


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_login_a_set_that_cannot_be_read_asks_nobody(tmp_path, how):
    d = sub_run(tmp_path, "p1-login")
    (d / "httpx.json").write_text("".join(json.dumps(login_row(ip)) + "\n"
                                          for ip in (QUIET, OTHER)))
    guard = FakeGuard(d)
    guard.quiet_set = UNREADABLE[how]
    asked = login_table(guard)
    ctx = make_ctx(d, guard)
    ctx.login_read = True
    result = login.run(ctx)
    assert asked == [] and result.state == "done"
    assert row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
@pytest.mark.parametrize("intensity", [SEQUENTIAL, TODAY, SCALE], ids=["seq", "today", "scale"])
def test_must_fix_1_tls_a_set_that_cannot_be_read_makes_no_call(tmp_path, how, intensity):
    d = sub_run(tmp_path, "p1-tls")
    versions_json(d, {QUIET: [(443, "https", True), (8443, "https", True)],
                      OTHER: [(443, "https", True)]})
    guard = play_testssl(d)
    guard.quiet_set = UNREADABLE[how]
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=intensity))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_ssh_a_set_that_cannot_be_read_makes_no_call(tmp_path, how):
    d = sub_run(tmp_path, "p1-ssh")
    ports_json(d, {QUIET: [22], OTHER: [22]})
    guard = play_ssh_audit(d)
    guard.quiet_set = UNREADABLE[how]
    result = ssh.run(make_ctx(d, guard, tools=tool_infos("ssh-audit")))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_hv_reads_a_set_that_cannot_be_read_makes_no_read(tmp_path, how):
    guard = HvGuard(runs(tmp_path), PLAN)
    guard.quiet_set = UNREADABLE[how]
    state, _ctx, stage, blocked = hand_off(tmp_path, guard)
    assert blocked is None
    assert [ev for ev in guard.events if isinstance(ev, tuple) and ev[0] == "read"] == []
    assert ESXI in state.auto_fragile
    assert {"item": ESXI, "why": "quiet"} in (stage.counts.get("not_checked") or [])


@pytest.mark.parametrize("how", sorted(UNREADABLE))
def test_must_fix_1_without_quiet_keeps_no_item_when_the_set_cannot_be_read(tmp_path, how):
    guard = FakeGuard(tmp_path)
    guard.quiet_set = UNREADABLE[how]
    kept, rows = without_quiet(guard, [QUIET, OTHER])
    assert kept == []
    assert rows == [{"item": QUIET, "why": "quiet"}, {"item": OTHER, "why": "quiet"}]


def read_then_raise(reads, good):
    """A quiet set that can be read for its first `good` reads and then cannot (a mid-stage failure)."""
    def reader():
        reads.append(1)
        if len(reads) <= good:
            return frozenset()
        raise RuntimeError("the quiet set could not be read")
    return reader


def test_must_fix_1_versions_its_jobs_fail_closed_when_the_set_stops_being_readable(tmp_path):
    """The table's read succeeds; each per-host job's own read fails: no call, both hosts recorded."""
    d = sub_run(tmp_path, "versions-read-then-raise")
    ports_json(d, {QUIET: [445], OTHER: [445]})
    guard = FakeGuard(d)
    guard.quiet_set = read_then_raise([], 1)
    result = versions.run(make_ctx(d, guard, tools=tool_infos("nmap"), intensity=SCALE))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


def test_must_fix_1_ssh_its_loop_fails_closed_when_the_set_stops_being_readable(tmp_path):
    d = sub_run(tmp_path, "ssh-read-then-raise")
    ports_json(d, {})
    versions_json(d, {DEAD: [(22, "ssh", False)]})
    guard = FakeGuard(d)
    guard.quiet_set = read_then_raise([], 1)
    result = ssh.run(make_ctx(d, guard, tools=tool_infos("ssh-audit")))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, DEAD)


def test_must_fix_1_tls_a_single_fails_closed_when_the_set_stops_being_readable(tmp_path):
    d = sub_run(tmp_path, "tls-single-read-then-raise")
    versions_json(d, {QUIET: [(443, "https", True)], OTHER: [(443, "https", True)]})
    guard = FakeGuard(d)
    guard.quiet_set = read_then_raise([], 1)
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


def test_must_fix_1_tls_a_retry_fails_closed_when_the_set_stops_being_readable(tmp_path):
    """The table's and the round's reads succeed (the batch runs); the retry's own read fails: no retry."""
    d = sub_run(tmp_path, "tls-retry-read-then-raise")
    versions_json(d, {TIMED: [(443, "https", True)], OTHER: [(8443, "https", True)]})

    def handler(tool, args, log):
        assert tool == "testssl-mass"
        path = Path(args[args.index("--file") + 1])
        for line in path.read_text().splitlines():
            toks = line.split(" ")
            Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {toks[-1]}\n")
            Path(toks[toks.index("--jsonfile") + 1]).write_text(
                INTERRUPTED if toks[-1] == f"{TIMED}:443" else TESTSSL_JSON)
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = read_then_raise([], 2)
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=TODAY))
    assert not [a for tool, a in guard.calls if tool == "testssl"]
    assert result.state == "done" and row_in(result, TIMED)


@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_must_fix_1_web_still_asked_fails_closed_when_the_set_stops_being_readable(
        tmp_path, intensity):
    """The plain httpx list's read succeeds (so httpx runs); nuclei's read fails: no nuclei call, rows."""
    d = sub_run(tmp_path, "web-still-asked-read-then-raise")
    versions_json(d, {QUIET: [(80, "http", False)], OTHER: [(80, "http", False)]})
    guard = FakeGuard(d, handler=web_handler(d))
    guard.quiet_set = read_then_raise([], 1)
    result = web.run(make_ctx(d, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei", "httpx"), intensity=intensity))
    assert not [c for c in guard.calls if c[0] == "nuclei"]
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


# Must-fix 3: the filter points the r1 mutants survived (seeded and mid-stage).

def test_must_fix_3_web_a_seeded_quiet_address_makes_no_name_call(tmp_path):
    """The name-group filter: a name pair whose only address is quiet asks nothing, and the stage counts no url."""
    d = sub_run(tmp_path, "web-names-seeded")
    versions_json(d, {"192.0.2.3": [(443, "https", True)],
                      "192.0.2.4": [(443, "https", True)]})
    guard = guarded(FakeGuard(d, handler=web_handler(d)), quiet_guard(tmp_path, ["192.0.2.3"]))
    result = web.run(name_web_ctx(d, guard, ((NAME, ("192.0.2.3",)),), profile={"nuclei": False}))
    assert result.state == "done", result
    assert not [a for t, a in guard.calls if t == "httpx"
                and any("192.0.2.3" in str(x) for x in a)]
    assert f"httpx-{NAME}.json" not in guard.logs
    assert any("192.0.2.4" in str(x) for t, a in guard.calls if t == "httpx" for x in a)
    assert result.counts["urls"] == 1 and result.counts.get("name_targets") == 0
    assert row_in(result, "192.0.2.3")


@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_must_fix_3_web_nuclei_still_asked_drops_a_mark_landing_during_httpx(
        tmp_path, intensity):
    """A mark that lands in the plain httpx call never reaches a nuclei call, in either preset."""
    d = sub_run(tmp_path, "web-nuclei-mid-mark")
    versions_json(d, {QUIET: [(80, "http", False)], OTHER: [(80, "http", False)]})
    real = quiet_guard(tmp_path, (QUIET, OTHER), mark=False)
    state = DeferredQuiet(real)
    play = web_handler(d)

    def handler(tool, args, log):
        rc = play(tool, args, log)
        if tool == "httpx" and not state.on:
            real.quiet(QUIET, "no_answer")
            state.on = True
        return rc

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = web.run(make_ctx(d, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei", "httpx"), intensity=intensity))
    assert result.state == "done", result
    nuclei = [a for t, a in guard.calls if t == "nuclei"]
    assert nuclei and not any(QUIET in str(x) for a in nuclei for x in a)
    assert row_in(result, QUIET)


def test_must_fix_3_tls_a_mark_between_scale_rounds_drops_the_address(tmp_path):
    """The round re-read: a mark in round 1 leaves the address out of round 2's mass file."""
    d = sub_run(tmp_path, "tls-scale-rounds")
    versions_json(d, {QUIET: [(443, "https", True), (8443, "https", True)],
                      OTHER: [(443, "https", True), (8443, "https", True)]})
    real = quiet_guard(tmp_path, [QUIET], mark=False)
    state = DeferredQuiet(real)
    files = []

    def handler(tool, args, log):
        if tool == "testssl":
            out = Path(args[args.index("--jsonfile") + 1])
            (out if out.is_absolute() else d / out).write_text(TESTSSL_JSON)
            return 0
        path = Path(args[args.index("--file") + 1])
        lines = path.read_text().splitlines()
        files.append([line.split(" ")[-1] for line in lines])
        for line in lines:
            toks = line.split(" ")
            Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {toks[-1]}\n")
            Path(toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
        if not state.on:
            real.quiet(QUIET, "no_answer")
            state.on = True
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=SCALE))
    assert result.state == "done", result
    assert len(files) == 1                     # round 2 is one target: the sequential path, no file
    assert any(QUIET in t for t in files[0])   # round 1 ran before the mark landed
    assert not [a for t, a in guard.calls if t == "testssl" and QUIET in a[-1]]
    assert row_in(result, QUIET)


def test_must_fix_3_tls_a_single_re_reads_the_set_after_the_table(tmp_path):
    """The sequential single's own read: a mark after the table read is filtered before the call."""
    d = sub_run(tmp_path, "tls-single-reread")
    versions_json(d, {QUIET: [(443, "https", True)], OTHER: [(443, "https", True)]})
    real = quiet_guard(tmp_path, [QUIET])
    reads = []

    def reader():
        reads.append(1)
        return frozenset() if len(reads) == 1 else real.quiet_set()

    guard = FakeGuard(d, handler=play_testssl(d).handler)
    guard.quiet_set = reader
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for t, a in guard.calls if t == "testssl"] == [f"{OTHER}:443"]
    assert result.state == "done" and row_in(result, QUIET)


@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_must_fix_3_tls_a_quiet_target_never_reaches_the_mass_file(tmp_path, intensity):
    """The table filter and the round re-read together: the default presets' mass file holds no quiet target."""
    d = sub_run(tmp_path, "tls-table-round")
    versions_json(d, {QUIET: [(443, "https", True)], OTHER: [(443, "https", True)],
                      THIRD: [(443, "https", True)]})
    play = play_testssl(d).handler
    files = []

    def handler(tool, args, log):
        if tool == "testssl":
            return play(tool, args, log)
        path = Path(args[args.index("--file") + 1])
        files.append(path.read_text())
        for line in path.read_text().splitlines():
            toks = line.split(" ")
            Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {toks[-1]}\n")
            Path(toks[toks.index("--jsonfile") + 1]).write_text(TESTSSL_JSON)
        return 0

    guard = guarded(FakeGuard(d, handler=handler), quiet_guard(tmp_path, [QUIET]))
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=intensity))
    assert result.state == "done", result
    assert files and all(QUIET not in text for text in files)
    assert row_in(result, QUIET)


# Must-fix 4: the ports and web-name filters re-read before each call.

def test_must_fix_4_ports_a_mark_during_naabu_filters_the_extra_and_confirm_calls(tmp_path):
    """Probe P2's shape: the mark lands inside the top naabu call; neither later call names the address, and its naabu
    ports stay in ports.json marked unconfirmed (R29 bars every deep probe) with a not-checked row."""
    d = sub_run(tmp_path, "ports-naabu-mid-mark")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    real = quiet_guard(tmp_path, [QUIET], mark=False)
    state = DeferredQuiet(real)
    inner = naabu_then_nmap(d, [(QUIET, 22), (OTHER, 22)],
                            xml=nmap_xml(xhost(OTHER, ports=xport(22, "ssh"))))
    play = inner.handler

    def handler(tool, args, log):
        rc = play(tool, args, log)
        if tool == "naabu" and not state.on:
            real.quiet(QUIET, "no_answer")      # the mark lands while the top naabu call runs
            state.on = True
        return rc

    inner.handler = handler
    inner.quiet_set = state
    result = ports.run(make_ctx(d, inner, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert result.state == "done", result
    extra = [a for t, a in inner.calls[1:] if t == "naabu"]
    confirm = [a for t, a in inner.calls if t == "nmap"]
    assert extra and all(QUIET not in x for a in extra for x in a)
    assert confirm and all(QUIET not in x for a in confirm for x in a)
    table = json.loads((d / "ports.json").read_text())
    assert [(p["port"], p.get("unconfirmed")) for p in table[QUIET]] == [(22, True)]
    assert row_in(result, QUIET)


def test_must_fix_4_ports_a_mark_during_the_top_ports_call_filters_the_extra_call(tmp_path):
    """The nmap-only path: the extra (signature-ports) call re-reads and leaves a late mark out."""
    d = sub_run(tmp_path, "ports-nmap-mid-mark")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    real = quiet_guard(tmp_path, [QUIET], mark=False)
    state = DeferredQuiet(real)
    extra_calls = []

    def handler(tool, args, log):
        assert tool == "nmap"
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(nmap_xml(*[xhost(h, ports=xport(22, "ssh")) for h in hosts]))
        if "--top-ports" in args and not state.on:
            real.quiet(QUIET, "no_answer")
            state.on = True
        elif "--top-ports" not in args:
            extra_calls.append(args)
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap")))
    assert result.state in ("done", "partial"), result
    assert extra_calls and all(QUIET not in x for a in extra_calls for x in a)
    assert row_in(result, QUIET)


def test_must_fix_4_ports_a_mark_during_naabu_drops_a_whole_confirm_group(tmp_path):
    """Scale's grouped confirmation: a group whose every host is quiet makes no call, and its naabu ports stay
    unconfirmed."""
    d = sub_run(tmp_path, "ports-group-mid-mark")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    real = quiet_guard(tmp_path, [QUIET], mark=False)
    state = DeferredQuiet(real)

    def line(ip, port):
        return json.dumps({"ip": ip, "port": port, "protocol": "tcp", "tls": False,
                           "timestamp": "2026-11-13T10:01:02+05:30"})

    def handler(tool, args, log):
        if tool == "naabu":
            (d / "naabu.json").write_text(line(QUIET, 22) + "\n" + line(OTHER, 445) + "\n")
            if not state.on:
                real.quiet(QUIET, "no_answer")
                state.on = True
            return 0
        assert "--top-ports" not in args          # the confirmation only: one call per port-list group
        out = args[args.index("-oX") + 1]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        ports = [int(x) for x in args[args.index("-p") + 1].split(",")]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        p.write_text(nmap_xml(*[xhost(h, ports="".join(xport(n, "tcp") for n in ports))
                                for h in hosts]))
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu"), intensity=SCALE))
    assert result.state == "done", result
    nmap_calls = [a for t, a in guard.calls if t == "nmap"]
    assert len(nmap_calls) == 1 and all(QUIET not in x for x in nmap_calls[0])
    table = json.loads((d / "ports.json").read_text())
    assert [(p["port"], p.get("unconfirmed")) for p in table[QUIET]] == [(22, True)]
    assert [p["port"] for p in table[OTHER]] == [445]
    assert row_in(result, QUIET)


def test_must_fix_4_web_a_mark_after_the_plain_httpx_call_filters_the_name_call(tmp_path):
    """Probe P2's web-name shape: the name call re-reads the set, so a mark that landed after the plain call is left
    out and recorded."""
    d = sub_run(tmp_path, "web-name-mid-mark")
    versions_json(d, {"192.0.2.3": [(443, "https", True)],
                      "192.0.2.4": [(443, "https", True)]})
    real = quiet_guard(tmp_path, ["192.0.2.3"], mark=False)
    state = DeferredQuiet(real)
    play = web_handler(d)

    def handler(tool, args, log):
        rc = play(tool, args, log)
        if tool == "httpx" and not state.on:
            real.quiet("192.0.2.3", "no_answer")
            state.on = True
        return rc

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = web.run(name_web_ctx(d, guard, ((NAME, ("192.0.2.3",)),),
                                  profile={"nuclei": False}))
    assert result.state == "done", result
    assert not [a for t, a in guard.calls if t == "httpx"
                and any("192.0.2.3" in str(x) for x in a)]
    assert f"httpx-{NAME}.json" not in guard.logs
    assert row_in(result, "192.0.2.3")


# Must-fix 5: one snapshot per round and set membership (no per-target copy, no list scan).

def test_must_fix_5_the_tls_round_takes_one_snapshot_and_uses_set_membership():
    """65,536 quiet addresses, a 4,096-target round: one read of the set and little CPU time (the r1 code took
    ~22 s: a per-target copy plus a list scan). Process time, not wall time: NEXT 638 is the wall-clock flake
    (review r2 R2-c). Both blocks are in the RFC 2544 benchmark range (review r2 R2-d)."""
    big = set(f"198.18.{n // 256}.{n % 256}" for n in range(65536))   # the real Guard keeps a set
    reads = []

    class Guard:
        def quiet_set(self):
            reads.append(1)
            return frozenset(big)      # and snapshots it: a copy per read, as the real Guard does

    class Ctx:
        guard = Guard()

    rnd = [(f"198.19.{n // 256}.{n % 256}", 443, None, None) for n in range(4096)]
    rows = []
    started = time.process_time()
    kept = tls._quiet_round(Ctx(), rnd, rows)
    elapsed = time.process_time() - started
    assert kept == rnd and rows == [] and len(reads) == 1
    assert elapsed < 2.0, f"a 4,096-target round over a 65,536-address set took {elapsed:.3f} s of CPU"


def test_must_fix_5_the_round_records_each_dropped_address_once():
    reads = []

    class Guard:
        def quiet_set(self):
            reads.append(1)
            return frozenset({QUIET})

    class Ctx:
        guard = Guard()

    rnd = [(QUIET, 443, None, None), (OTHER, 443, None, None)]
    rows = []
    kept = tls._quiet_round(Ctx(), rnd, rows)
    assert kept == [(OTHER, 443, None, None)]
    assert rows == [{"item": QUIET, "why": "quiet"}] and len(reads) == 1


# Nits 7-13 (the r1 review's numbering).

def test_nit_7_quiet_url_fails_closed_even_without_a_readable_socket():
    assert web._quiet_url("not a url", None) is True               # unreadable set: quiet
    assert web._quiet_url("not a url", frozenset()) is False        # no address: never quiet, no row
    assert web._quiet_url("http://192.0.2.2:80", frozenset({QUIET})) is True
    assert web._quiet_url("http://192.0.2.3:80", frozenset({QUIET})) is False


def test_nit_7_without_quiet_writes_no_row_for_an_item_with_no_address(tmp_path):
    guard = FakeGuard(tmp_path)
    guard.quiet_set = None
    kept, rows = without_quiet(guard, [""])
    assert kept == [] and rows == []


def test_nit_8_the_stop_counts_gain_quiet_skipped_only_when_non_zero(tmp_path):
    d = sub_run(tmp_path, "versions-stop-nokey")
    ctx = make_ctx(d, FakeGuard(d))
    out = d / "versions"
    out.mkdir()
    done = Future()
    done.set_result(None)
    counts = versions._keep_finished(ctx, out, [OTHER], [done])
    assert "quiet_skipped" not in counts and counts["finished"] == [OTHER]


def test_nit_9_a_failing_quiet_row_merge_cannot_replace_the_stop(tmp_path, monkeypatch):
    d = sub_run(tmp_path, "versions-stop-rows")
    ctx = make_ctx(d, FakeGuard(d))
    out = d / "versions"
    out.mkdir()
    done = Future()
    done.set_result(versions.QUIET_SKIP)
    stop = Stopped()
    monkeypatch.setattr(versions, "note_not_checked",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("boom")))
    got = versions._stopped_with_finished(ctx, out, [QUIET], [done], stop, [])
    assert got is stop
    assert got.counts["not_finished"][0]["ip"] == QUIET


@pytest.mark.parametrize("fail_on", ["plain", "name"])
def test_nit_12_a_failed_httpx_call_still_records_the_quiet_rows(tmp_path, fail_on):
    d = sub_run(tmp_path, f"web-httpx-exit-{fail_on}")
    versions_json(d, {"192.0.2.3": [(443, "https", True)],
                      "192.0.2.4": [(443, "https", True)]})
    guard = guarded(FakeGuard(d), quiet_guard(tmp_path, ["192.0.2.3"]))
    play = web_handler(d)

    def handler(tool, args, log):
        if tool == "httpx" and fail_on == "plain" and "-H" not in args:
            return 1
        if tool == "httpx" and fail_on == "name" and "-H" in args:
            return 1
        return play(tool, args, log)

    guard.handler = handler
    names = ((NAME, ("192.0.2.3", "192.0.2.4")),)
    result = web.run(name_web_ctx(d, guard, names, profile={"nuclei": False}))
    assert result.state == "failed", result
    assert row_in(result, "192.0.2.3")


def test_nit_13_login_a_device_both_fragile_and_quiet_reads_fragile(tmp_path):
    d = sub_run(tmp_path, "login-fragile-quiet")
    (d / "httpx.json").write_text(json.dumps(login_row(QUIET)) + "\n")
    guard = guarded(FakeGuard(d), quiet_guard(tmp_path, [QUIET]))
    assert login_table(guard) == []
    ctx = make_ctx(d, guard, scope=make_scope(["192.0.2.0/24"], fragile=[f"{QUIET}/32"]))
    ctx.login_read = True
    result = login.run(ctx)
    entries = json.loads((d / "login.json").read_text())["entries"]
    assert [e["why"] for e in entries] == ["fragile"]
    assert not row_in(result, QUIET)


# Review r2 fixes (the pen's r3 brief: MF1 and MF4 remainder, R2-a, R2-b, the three nits).

@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_must_fix_1_tls_the_round_fails_closed_when_the_set_stops_being_readable(
        tmp_path, intensity):
    """Review r2 MF1 remainder: the target table's read succeeds; the round's own read fails, so the whole
    round is left out (no testssl-mass and no testssl call) and every address gets a row. Kills FO9, the
    round's `quiet is None` branch keeping its targets."""
    d = sub_run(tmp_path, "tls-round-read-then-raise")
    versions_json(d, {QUIET: [(443, "https", True)], OTHER: [(443, "https", True)]})
    guard = play_testssl(d)
    guard.quiet_set = read_then_raise([], 1)
    result = tls.run(make_ctx(d, guard, tools=tool_infos("testssl"), intensity=intensity))
    assert guard.calls == []
    assert result.state == "done" and row_in(result, QUIET) and row_in(result, OTHER)


def test_must_fix_1_ports_a_re_read_that_fails_makes_no_call(tmp_path):
    """Review r2 FO10/FO11: the stage-start read succeeds; the extra call's re-read and each confirmation
    job's own re-read fail, so neither call is made. R2-b then falls back as a failed signature call would.
    Kills FO10 (`_drop_quiet` keeping all on None) and FO11 (the job read doing the same)."""
    d = sub_run(tmp_path, "ports-re-read-read-then-raise")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    inner = naabu_then_nmap(d, [(QUIET, 80), (OTHER, 80)],
                            xml=nmap_xml(xhost(QUIET, ports=xport(80, "http")),
                                         xhost(OTHER, ports=xport(80, "http"))))
    inner.quiet_set = read_then_raise([], 1)
    result = ports.run(make_ctx(d, inner, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert [tool for tool, _args in inner.calls] == ["naabu"]     # only the top-ports call
    assert result.state == "partial"                              # R2-b: the signature call was not made
    assert {h["ip"] for h in result.counts["auto_fragile_fallback"]} == {QUIET, OTHER}


def test_must_fix_1_web_a_name_re_read_that_fails_makes_no_call(tmp_path):
    """Review r2 FO12: the plain list's read and the stage-start name read succeed; the name call's own
    re-read fails, so no name call is made and the address gets a row."""
    d = sub_run(tmp_path, "web-name-read-then-raise")
    versions_json(d, {CDN_IP: [(443, "https", True)], "192.0.2.4": [(443, "https", True)]})
    guard = FakeGuard(d, handler=web_handler(d))
    guard.quiet_set = read_then_raise([], 2)
    result = web.run(name_web_ctx(d, guard, ((NAME, (CDN_IP,)),), profile={"nuclei": False}))
    assert f"httpx-{NAME}.log" not in guard.logs
    assert result.state == "done" and row_in(result, CDN_IP)


def test_must_fix_4_ports_the_fragile_extra_call_re_reads_on_the_naabu_path(tmp_path):
    """Review r2 MF4 remainder (mutant P3): a site-fragile host marked during the first extra (rest) call:
    the fragile extra call and the confirmation never name it, its naabu ports stay unconfirmed, row."""
    d = sub_run(tmp_path, "ports-naabu-frag-mid-mark")
    frag_ip = "192.0.2.3"
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, frag_ip)]))
    real = quiet_guard(tmp_path, (QUIET, frag_ip), mark=False)
    state = DeferredQuiet(real)
    calls = []

    def line(ip, port):
        return json.dumps({"ip": ip, "port": port, "protocol": "tcp", "tls": False,
                           "timestamp": "2026-11-13T10:01:02+05:30"})

    def handler(tool, args, log):
        calls.append((tool, list(args)))
        if tool == "naabu":
            if "-top-ports" in args:
                (d / "naabu.json").write_text(line(QUIET, 22) + "\n" + line(frag_ip, 80) + "\n")
            elif not state.on:
                real.quiet(frag_ip, "no_answer")    # the mark lands inside the first extra (rest) call
                state.on = True
            return 0
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        pts = [int(x) for x in args[args.index("-p") + 1].split(",")]
        p.write_text(nmap_xml(*[xhost(h, ports="".join(xport(n, "tcp") for n in pts))
                                for h in hosts]))
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000}, ports_extra=(8080,),
                                tools=tool_infos("nmap", "naabu"), intensity=TODAY,
                                scope=make_scope(["192.0.2.0/24"], fragile=[f"{frag_ip}/32"])))
    assert result.state == "done", result
    later = [(tool, args) for tool, args in calls[1:] if any(frag_ip in str(x) for x in args)]
    assert later == []
    table = json.loads((d / "ports.json").read_text())
    assert [(p["port"], p.get("unconfirmed")) for p in table[frag_ip]] == [(80, True)]
    assert row_in(result, frag_ip)


def test_must_fix_4_ports_the_fragile_extra_call_re_reads_on_the_nmap_only_path(tmp_path):
    """Review r2 MF4 remainder (mutant P4): the same shape without naabu: the first extra call (ports-extra
    .xml) marks the site-fragile host, so the fragile extra call leaves it out, and its row is recorded."""
    d = sub_run(tmp_path, "ports-nmap-frag-mid-mark")
    frag_ip = "192.0.2.3"
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, frag_ip)]))
    real = quiet_guard(tmp_path, (QUIET, frag_ip), mark=False)
    state = DeferredQuiet(real)
    calls = []

    def handler(tool, args, log):
        assert tool == "nmap"
        calls.append(list(args))
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(nmap_xml(*[xhost(h, ports=xport(80, "http")) for h in hosts]))
        if out == "ports-extra.xml" and not state.on:
            real.quiet(frag_ip, "no_answer")        # the mark lands inside the first extra call
            state.on = True
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000}, ports_extra=(8080,),
                                tools=tool_infos("nmap"), intensity=TODAY,
                                scope=make_scope(["192.0.2.0/24"], fragile=[f"{frag_ip}/32"])))
    assert result.state in ("done", "partial"), result
    later = [args for args in calls[1:] if any(frag_ip in str(x) for x in args)]
    assert later == []
    assert row_in(result, frag_ip)


def test_must_fix_4_ports_the_confirm_re_read_records_its_own_row(tmp_path):
    """Review r2 P10: a mark landing after the extra call's re-read is seen by the confirmation's own read,
    whose row is the only one recorded for that address (the earlier re-reads ran before the mark)."""
    d = sub_run(tmp_path, "ports-confirm-row-mid-mark")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    real = quiet_guard(tmp_path, (QUIET, OTHER), mark=False)
    state = DeferredQuiet(real)

    def line(ip, port):
        return json.dumps({"ip": ip, "port": port, "protocol": "tcp", "tls": False,
                           "timestamp": "2026-11-13T10:01:02+05:30"})

    def handler(tool, args, log):
        if tool == "naabu":
            if "-top-ports" in args:
                (d / "naabu.json").write_text(line(QUIET, 22) + "\n" + line(OTHER, 80) + "\n")
            else:                                   # the extra (rest) call: the mark lands as it ends
                real.quiet(QUIET, "no_answer")
                state.on = True
            return 0
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        pts = [int(x) for x in args[args.index("-p") + 1].split(",")]
        p.write_text(nmap_xml(*[xhost(h, ports="".join(xport(n, "tcp") for n in pts))
                                for h in hosts]))
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000}, ports_extra=(8080,),
                                tools=tool_infos("nmap", "naabu"), intensity=TODAY))
    assert result.state == "done", result
    nmap = [a for tool, a in guard.calls if tool == "nmap"]
    assert nmap and all(QUIET not in x for a in nmap for x in a)
    table = json.loads((d / "ports.json").read_text())
    assert [(p["port"], p.get("unconfirmed")) for p in table[QUIET]] == [(22, True)]
    assert row_in(result, QUIET)


def test_r2_a_ports_each_confirm_job_re_reads_before_it_builds_its_call(tmp_path):
    """Review r2 R2-a (probe P3b): today, a site-fragile host; the mark lands inside the first (non-fragile)
    confirmation call. The second group's job re-reads when it starts, so ports-fragile.xml never names the
    marked host, its naabu port stays unconfirmed and it gets a row."""
    d = sub_run(tmp_path, "ports-confirm-job-reread")
    frag_ip = "192.0.2.3"
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, frag_ip)]))
    real = quiet_guard(tmp_path, (QUIET, frag_ip), mark=False)
    state = DeferredQuiet(real)
    calls = []

    def line(ip, port):
        return json.dumps({"ip": ip, "port": port, "protocol": "tcp", "tls": False,
                           "timestamp": "2026-11-13T10:01:02+05:30"})

    def handler(tool, args, log):
        if tool == "naabu":
            if "-top-ports" in args:
                (d / "naabu.json").write_text(line(QUIET, 22) + "\n" + line(frag_ip, 80) + "\n")
            return 0
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        calls.append((out, hosts))
        if out == "ports.xml" and not state.on:
            real.quiet(frag_ip, "no_answer")        # the mark lands inside the first confirm call
            state.on = True
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        pts = [int(x) for x in args[args.index("-p") + 1].split(",")]
        p.write_text(nmap_xml(*[xhost(h, ports="".join(xport(n, "tcp") for n in pts))
                                for h in hosts]))
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu"), intensity=TODAY,
                                scope=make_scope(["192.0.2.0/24"], fragile=[f"{frag_ip}/32"])))
    assert result.state == "done", result
    confirm = [c for c in calls if c[0].startswith("ports")]
    assert [c[0] for c in confirm] == ["ports.xml"]     # ports-fragile.xml never ran
    assert all(frag_ip not in hosts for _out, hosts in confirm)
    table = json.loads((d / "ports.json").read_text())
    assert [(p["port"], p.get("unconfirmed")) for p in table[frag_ip]] == [(80, True)]
    assert row_in(result, frag_ip)


def test_r2_a_ports_a_group_that_starts_after_a_mark_is_re_read(tmp_path):
    """Review r2 R2-a (probe P3): scale, 18 distinct port lists (more than the 16 nmap slots). The mark lands
    inside the first confirmation call; every group that starts later waited for a slot and re-reads, so no
    call names the marked address; its naabu ports stay unconfirmed and it gets a row."""
    ips = [f"192.0.2.{10 + i}" for i in range(18)]
    late = ips[-1]
    d = sub_run(tmp_path, "ports-confirm-scale-reread")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in ips]))
    real = quiet_guard(tmp_path, ips, mark=False)
    state = DeferredQuiet(real)
    marked = threading.Event()
    lock = threading.Lock()
    order = []

    def line(ip, port):
        return json.dumps({"ip": ip, "port": port, "protocol": "tcp", "tls": False,
                           "timestamp": "2026-11-13T10:01:02+05:30"})

    def handler(tool, args, log):
        if tool == "naabu":
            if "-top-ports" in args:
                (d / "naabu.json").write_text(
                    "".join(line(ip, 1000 + n) + "\n" for n, ip in enumerate(ips)))
            return 0
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        with lock:
            order.append(hosts)
            if not marked.is_set():
                real.quiet(late, "no_answer")       # the mark lands inside the first call to run
                state.on = True
                marked.set()
        out = args[args.index("-oX") + 1]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        pts = [int(x) for x in args[args.index("-p") + 1].split(",")]
        p.write_text(nmap_xml(*[xhost(h, ports="".join(xport(n, "tcp") for n in pts))
                                for h in hosts]))
        marked.wait(5)
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = state
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu"), intensity=SCALE))
    assert result.state == "done", result
    assert all(late not in hosts for hosts in order)     # the late group's job re-read and made no call
    table = json.loads((d / "ports.json").read_text())
    assert [(p["port"], p.get("unconfirmed")) for p in table[late]] == [(1017, True)]
    assert row_in(result, late)


def test_r2_b_ports_an_unreadable_re_read_falls_back_like_a_failed_signature_call(tmp_path):
    """Review r2 R2-b (probe N1): nmap-only; the stage-start read works, every later read fails, so the
    signature call is not made. The stage must fall back as a failed signature call does (both hosts
    auto-fragile), never skip the fallback silently."""
    d = sub_run(tmp_path, "ports-r2b-unreadable")
    (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                              for ip in (QUIET, OTHER)]))
    seen = []

    def handler(tool, args, log):
        assert tool == "nmap"
        seen.append(list(args))
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args[:args.index("-oX")] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)]
        p = d / out
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(nmap_xml(*[xhost(h, ports=xport(80, "http")) for h in hosts]))
        return 0

    guard = FakeGuard(d, handler=handler)
    guard.quiet_set = read_then_raise([], 1)
    result = ports.run(make_ctx(d, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap")))
    assert [args for args in seen if "--top-ports" not in args] == []    # no signature call
    assert result.state == "partial"
    assert {h["ip"] for h in result.counts["auto_fragile_fallback"]} == {QUIET, OTHER}
    assert "quiet set unreadable" in result.reason
