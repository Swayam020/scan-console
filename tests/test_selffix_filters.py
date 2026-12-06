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
import time
from concurrent.futures import Future
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, tool_infos, xhost, xport
from scanengine import loginread
from scanengine.grammar import Ctx
from scanengine.guard import Guard, Stopped
from scanengine.intensity import SCALE, TODAY, Intensity
from scanengine.pipeline import FILTERED_STAGES, NO_PROBE_STAGES, STAGE_ORDER, run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import (StageResult, login, ports, smb, ssh, tls, versions, web,
                              without_quiet)
from test_hvcheck_step3_handoff import ESXI, HvGuard, PLAN, hand_off, runs
from test_stages import (CDN, CDN_IP, NAME, SEQUENTIAL, SSH_LOG, TESTSSL_JSON, name_tls_ctx,
                         name_web_ctx, naabu_then_nmap, nxc_plays, play_ssh_audit, play_testssl,
                         ports_json, versions_json)

CONFIG = Path(__file__).resolve().parents[1] / "config"
QUIET, OTHER = "192.0.2.2", "192.0.2.3"
THIRD = "192.0.2.7"                    # a second non-quiet target: the mass path needs two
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
    """65,536 quiet addresses, a 4,096-target round: one read of the set and well under a second (the r1 code took
    ~22 s: a per-target copy plus a list scan)."""
    big = set(f"198.18.{n // 256}.{n % 256}" for n in range(65536))   # the real Guard keeps a set
    reads = []

    class Guard:
        def quiet_set(self):
            reads.append(1)
            return frozenset(big)      # and snapshots it: a copy per read, as the real Guard does

    class Ctx:
        guard = Guard()

    rnd = [(f"10.0.{n // 256}.{n % 256}", 443, None, None) for n in range(4096)]
    rows = []
    started = time.perf_counter()
    kept = tls._quiet_round(Ctx(), rnd, rows)
    elapsed = time.perf_counter() - started
    assert kept == rnd and rows == [] and len(reads) == 1
    assert elapsed < 0.5, f"a 4,096-target round over a 65,536-address set took {elapsed:.3f} s"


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
