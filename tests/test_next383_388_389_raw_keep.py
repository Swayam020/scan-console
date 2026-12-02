"""NEXT 383 + 388 + 389: what a run folder keeps of what the devices said (361 safety final P-2..P-4).

383: a Stop that kills the engine (or an engine that died on its own) leaves the call that was running with its raw
     exchange in its output file: the console sweeps that run's own listed files once the engine and its tools are gone,
     never another run's folder; a failure is audited in the site's guard log and never raised.
388: (a) nuclei's stdout carries every finding line with its extracted-results, a second copy in the per-call log: the
     guard sends nuclei's and httpx's stdout nowhere when the call has its own results file (-jle / -o), so the logs hold
     the stderr side only (loopback kit: briefs/next383-notes.md); the results are the same. (b) a file that could not be
     cleaned is counted (web counts raw_scrub_failed, the Stop path too) and the report says so. (c) the console's log
     tail and its Live view never show a raw httpx row or a finding line, from this run or an older one: the web logs
     are tailed for the stderr-side lines only, and Live reads httpx's -o file for port, status, server and time only.
389: httpx -irh keeps every response header in its -o file, Set-Cookie values included: the guard reduces each cookie
     to its name and flags (webcarry._cookie, the fingerprint's own reduction), so the fingerprint and the CDN read are
     the same as before.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

from scanengine import cdn, guard as _guard, webcarry
from scanengine.guard import Guard
from scanengine.intensity import TODAY

from test_guard import RAW_HIT, RAW_HIT_KEPT, audit_lines, ctx, listed_raw  # noqa: F401  (ctx is a fixture)

PLANTED_COOKIE = "planted-session-value-77"
EXTRACTED = "SECRET-EXTRACTED-VALUE"
FINDING_LINE = f'[next361-leak:pw-line] [http] [high] http://192.0.2.5:80/config.txt ["{EXTRACTED}"]'
INF_LINE = "[INF] Skipped 192.0.2.6:80 from target list as found unresponsive permanently: no address"
STATS_LINE = "[0:00:05] | Templates: 2 | Hosts: 1 | RPS: 0 | Matched: 1 | Errors: 0 | Requests: 2/2 (100%)"
# the row httpx v1.12.0 -irh wrote on the loopback kit (briefs/next383-notes.md), its addresses swapped for test ones
HTTPX_ROW = {"timestamp": "2026-12-01T23:29:01.5+05:30", "hash": {"body_sha256": "ab" * 32},
             "port": "80", "url": "http://192.0.2.5:80", "input": "http://192.0.2.5:80", "scheme": "http",
             "webserver": "BaseHTTP/0.6 Python/3.9.23", "content_length": 2, "method": "GET", "host": "192.0.2.5",
             "host_ip": "192.0.2.5", "path": "/", "status_code": 200, "tech": ["Python"], "words": 1, "lines": 1,
             "failed": False, "knowledgebase": {"PageType": "other", "pHash": 0}, "a": ["192.0.2.5"],
             "header": {"content_length": "2", "date": "Tue, 01 Dec 2026 17:58:55 GMT",
                        "server": "BaseHTTP/0.6 Python/3.9.23",
                        "set_cookie": f"SID={PLANTED_COOKIE}; Path=/; HttpOnly, "
                                      f"lang=en-{PLANTED_COOKIE}; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Lax"}}


def tool_script(tmp_path, name, *, stdout_lines=(), stderr_lines=(), out_flag=None, out_lines=()):
    """A fake tool: prints `stdout_lines` and `stderr_lines`, and writes `out_lines` to the value of `out_flag`."""
    script = tmp_path / f"fake-{name}.py"
    script.write_text("#!" + sys.executable + "\n"
                      "import sys\n"
                      f"out_flag = {out_flag!r}\n"
                      "if out_flag and out_flag in sys.argv:\n"
                      "    with open(sys.argv[sys.argv.index(out_flag) + 1], 'w') as f:\n"
                      f"        f.write(''.join(l + '\\n' for l in {list(out_lines)!r}))\n"
                      f"for l in {list(stdout_lines)!r}:\n"
                      "    print(l, flush=True)\n"
                      f"for l in {list(stderr_lines)!r}:\n"
                      "    print(l, file=sys.stderr, flush=True)\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def guard_with(ctx, tmp_path, **tools):
    return Guard(ctx, tmp_path / "audit.jsonl", {k: str(v) for k, v in tools.items()}, intensity=TODAY)


HTTPX_ARGS = ["-u", "http://192.0.2.5:80", "-json", "-silent", "-irh", "-o", "httpx.json"]
NUCLEI_ARGS = ["-u", "http://192.0.2.5:80", "-as", "-jle", "nuclei.jsonl"]


# ---- 388(a): the per-call logs hold the stderr side only; the results are the same --------------------------------------

def test_a_nuclei_call_logs_no_finding_line_and_its_results_are_the_same(ctx, tmp_path):
    nuclei = tool_script(tmp_path, "nuclei", stdout_lines=[FINDING_LINE], stderr_lines=[INF_LINE, STATS_LINE],
                         out_flag="-jle", out_lines=[json.dumps(RAW_HIT)])
    g = guard_with(ctx, tmp_path, nuclei=nuclei)
    assert g.call("nuclei", NUCLEI_ARGS, "web-pass-a.log") == 0
    log = (ctx.run_dir / "web-pass-a.log").read_text()
    assert INF_LINE in log and STATS_LINE in log                 # what giveups and first_nuclei_stats read
    assert EXTRACTED not in log and "next361-leak" not in log
    assert json.loads((ctx.run_dir / "nuclei.jsonl").read_text()) == RAW_HIT_KEPT    # the results, by -jle only


def test_an_httpx_call_logs_no_row_and_its_results_are_the_same(ctx, tmp_path):
    row = {k: v for k, v in HTTPX_ROW.items() if k != "header"}
    httpx = tool_script(tmp_path, "httpx", stdout_lines=[json.dumps(row)], out_flag="-o", out_lines=[json.dumps(row)])
    g = guard_with(ctx, tmp_path, httpx=httpx)
    assert g.call("httpx", HTTPX_ARGS, "httpx.log") == 0
    assert (ctx.run_dir / "httpx.log").read_text() == ""
    assert [json.loads(l) for l in (ctx.run_dir / "httpx.json").read_text().splitlines()] == [row]


def test_an_httpx_call_with_no_results_file_keeps_its_stdout(ctx, tmp_path):
    """Its stdout is then the only copy of its rows: nothing is lost (no caller does this today)."""
    httpx = tool_script(tmp_path, "httpx", stdout_lines=['{"port": "80"}'])
    g = guard_with(ctx, tmp_path, httpx=httpx)
    g.call("httpx", ["-u", "http://192.0.2.5:80", "-json", "-silent"], "httpx.log")
    assert '{"port": "80"}' in (ctx.run_dir / "httpx.log").read_text()


def test_another_tool_still_logs_its_stdout(ctx, tmp_path):
    from helpers import ECHO
    from scanengine.grammar import Grammar, target_ip
    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": ECHO}, {"echoer": Grammar(positional=target_ip)})
    g.call("echoer", ["192.0.2.5"], "echo.log")
    assert "192.0.2.5" in (ctx.run_dir / "echo.log").read_text()


# ---- 389: Set-Cookie values never stay in httpx's -o file ----------------------------------------------------------------

def test_an_httpx_results_file_keeps_cookie_names_and_flags_only(ctx, tmp_path):
    httpx = tool_script(tmp_path, "httpx", out_flag="-o", out_lines=[json.dumps(HTTPX_ROW)])
    g = guard_with(ctx, tmp_path, httpx=httpx)
    g.call("httpx", HTTPX_ARGS, "httpx.log")
    text = (ctx.run_dir / "httpx.json").read_text()
    assert PLANTED_COOKIE not in text
    got = json.loads(text)
    assert got["header"]["set_cookie"] == ["SID=; httponly; path=/", "lang=; samesite=lax; secure"]
    assert {k: v for k, v in got.items() if k != "header"} == {k: v for k, v in HTTPX_ROW.items() if k != "header"}
    assert {k: v for k, v in got["header"].items() if k != "set_cookie"} == \
        {k: v for k, v in HTTPX_ROW["header"].items() if k != "set_cookie"}
    assert "httpx.json" in (ctx.run_dir / _guard.NUCLEI_OUTPUTS).read_text().split()     # the sweeps find it too


def test_the_fingerprint_and_the_cdn_read_are_the_same_after_the_reduction():
    raw = json.dumps(HTTPX_ROW).encode()
    reduced = json.loads(_guard.drop_cookie_values(raw))
    assert webcarry.fingerprint(reduced) == webcarry.fingerprint(HTTPX_ROW)
    assert webcarry.header_map(reduced["header"]) == webcarry.header_map(HTTPX_ROW["header"])
    assert cdn._cookie_names(reduced["header"]) == cdn._cookie_names(HTTPX_ROW["header"]) == ["SID", "lang"]


def test_the_cdn_edges_of_a_run_are_the_same_after_the_reduction(tmp_path):
    table = cdn.Table(entries=(cdn.Entry(name="edge", cookies=("sid",)),))
    run = tmp_path / "run"
    run.mkdir()
    (run / "httpx.json").write_text(json.dumps(HTTPX_ROW) + "\n")
    before = cdn.edges(run, table)
    _guard.scrub_raw_output(run / "httpx.json")
    assert PLANTED_COOKIE not in (run / "httpx.json").read_text()
    assert cdn.edges(run, table) == before and before


@pytest.mark.parametrize("cookie", [f"SID={PLANTED_COOKIE}", [f"SID={PLANTED_COOKIE}; Path=/", "b=2"], "", [], None,
                                    ["SID"], f"Set-Cookie={PLANTED_COOKIE}"])
def test_the_reduction_is_idempotent_and_keeps_names(cookie):
    once = _guard.drop_cookie_values(json.dumps({"port": "80", "header": {"set_cookie": cookie}}).encode())
    assert _guard.drop_cookie_values(once) == once and PLANTED_COOKIE.encode() not in once
    assert webcarry.header_map(json.loads(once)["header"]) == webcarry.header_map({"set_cookie": cookie})


def test_a_header_spelled_set_cookie_is_reduced_however_it_is_spelled():
    row = {"port": "80", "header": {"Set-Cookie": f"SID={PLANTED_COOKIE}", "SET_COOKIE": [f"x={PLANTED_COOKIE}"]}}
    out = _guard.drop_cookie_values(json.dumps(row).encode())
    assert PLANTED_COOKIE.encode() not in out
    assert json.loads(out)["header"] == {"Set-Cookie": ["SID="], "SET_COOKIE": ["x="]}


def test_a_row_with_no_cookie_keeps_its_bytes():
    plain = json.dumps({k: v for k, v in HTTPX_ROW.items() if k != "header"}).encode()
    data = plain + b"\n" + json.dumps({"header": {"server": "x"}}).encode() + b"\n"
    assert _guard.drop_cookie_values(data) == data


def test_a_torn_row_loses_its_cookie_tail_and_stays_torn():
    whole = json.dumps(HTTPX_ROW)
    torn = whole[:whole.index(PLANTED_COOKIE) + len(PLANTED_COOKIE) + 3].encode()     # the value whole, the row torn
    out = _guard.drop_cookie_values(b'{"port": "80"}\n' + torn)
    assert PLANTED_COOKIE.encode() not in out and out.startswith(b'{"port": "80"}\n')
    with pytest.raises(ValueError):
        json.loads(out.split(b"\n")[1])


def test_a_nuclei_line_is_left_to_the_nuclei_rule():
    """The listed-file sweep applies both rules; a nuclei line has no header object, so only its raw keys go."""
    out = _guard.drop_raw_output(json.dumps(RAW_HIT).encode())
    assert json.loads(out) == RAW_HIT_KEPT


def test_an_httpx_call_killed_at_its_timeout_is_reduced_too(ctx, tmp_path):
    import subprocess
    script = tmp_path / "slow-httpx.py"
    script.write_text("#!" + sys.executable + "\nimport sys, time\n"
                      "open(sys.argv[sys.argv.index('-o') + 1], 'w').write(" + repr(json.dumps(HTTPX_ROW) + "\n") + ")\n"
                      "time.sleep(60)\n", encoding="utf-8")
    script.chmod(0o755)
    g = guard_with(ctx, tmp_path, httpx=script)
    with pytest.raises(subprocess.TimeoutExpired):
        g.call("httpx", HTTPX_ARGS, "httpx.log", timeout=6)
    assert PLANTED_COOKIE not in (ctx.run_dir / "httpx.json").read_text()


def test_a_failed_httpx_reduction_is_audited_and_counted(ctx, tmp_path, monkeypatch):
    httpx = tool_script(tmp_path, "httpx", out_flag="-o", out_lines=[json.dumps(HTTPX_ROW)])
    g = guard_with(ctx, tmp_path, httpx=httpx)

    def broken(path):
        raise OSError("No space left on device")
    monkeypatch.setattr(_guard, "scrub_raw_output", broken)
    with pytest.raises(OSError):
        g.call("httpx", HTTPX_ARGS, "httpx.log")
    assert any(r["result"] == "SCRUB-FAILED" and r["tool"] == "httpx" for r in audit_lines(tmp_path))
    assert g.raw_left() == 1


def test_next405_a_call_scrub_holds_the_scrub_lock(ctx, tmp_path, monkeypatch):
    """NEXT 405 (392 r1 critical MINOR): one scrub at a time, a call's own and a sweep's (Guard._scrub_lock)."""
    g = guard_with(ctx, tmp_path)
    held = []
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda path: held.append(g._scrub_lock.locked()))
    g._scrub(ctx.run_dir / "nuclei.jsonl", None)
    assert held == [True]


# ---- 388(b): the count of files that could not be cleaned --------------------------------------------------------------

def test_raw_left_retries_then_counts(ctx, tmp_path, monkeypatch):
    nuclei = tool_script(tmp_path, "nuclei", out_flag="-jle", out_lines=[json.dumps(RAW_HIT)])
    g = guard_with(ctx, tmp_path, nuclei=nuclei)
    real = _guard.scrub_raw_output
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda p: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        g.call("nuclei", NUCLEI_ARGS, "n.log")
    assert g.raw_left() == 1
    monkeypatch.setattr(_guard, "scrub_raw_output", real)
    assert g.raw_left() == 0                        # the retry cleaned it
    assert json.loads((ctx.run_dir / "nuclei.jsonl").read_text()) == RAW_HIT_KEPT


def test_the_web_stage_records_the_count(monkeypatch):
    from scanengine import pipeline
    from scanengine.run import StageState

    class G:
        def __init__(self, n):
            self.n = n

        def raw_left(self):
            return self.n
    for n, want in ((2, {"raw_scrub_failed": 2}), (0, {})):
        stage = StageState("done", counts={"urls": 1})
        pipeline._record_raw_left(stage, G(n))
        assert stage.counts == {"urls": 1} | want
    stage = StageState("done", counts={"urls": 1})
    pipeline._record_raw_left(stage, object())       # a stand-in guard with no count: nothing, never a raise
    assert stage.counts == {"urls": 1}


def _report_pages(tmp_path, web_counts):
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.report import build_context, render_annex, render_main
    from scanengine.run import StageState
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = {"discover": StageState("done"), "web": StageState("done", counts=web_counts),
              "analyse": StageState("done")}
    c = build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW)
    return render_main(c), render_annex(c)


RAW_WORDS = "Raw web-check data may remain in this run folder"


def test_the_report_says_raw_data_may_remain(tmp_path):
    main, annex = _report_pages(tmp_path, {"urls": 3, "raw_scrub_failed": 2})
    assert f"{RAW_WORDS} (2 file(s) could not be cleaned)" in main
    assert f"{RAW_WORDS} (2 file(s) could not be cleaned)" in annex
    assert "raw_scrub_failed" not in main and "raw_scrub_failed" not in annex     # said once, not as a count


@pytest.mark.parametrize("n", [None, 0, -1, "2", True, 2.0])
def test_no_raw_line_without_a_count(tmp_path, n):
    main, annex = _report_pages(tmp_path, {"urls": 3} | ({} if n is None else {"raw_scrub_failed": n}))
    assert RAW_WORDS not in main and RAW_WORDS not in annex


# ---- 388(c): the console's log tail and Live view ----------------------------------------------------------------------

def plant_web_logs(run_dir: Path):
    """What an older run (before 388) left: httpx rows and finding lines in the per-call logs, with stderr lines."""
    (run_dir / "httpx.log").write_text(json.dumps(HTTPX_ROW) + "\n")
    (run_dir / "web-pass-a.log").write_text(f"{INF_LINE}\n{FINDING_LINE}\n{STATS_LINE}\n")
    (run_dir / "web-pass-b.log").write_text(f"{FINDING_LINE}\n")


def test_the_web_log_lines_are_the_stderr_side_only():
    from app.manager import web_log_lines
    lines = [json.dumps(HTTPX_ROW), INF_LINE, FINDING_LINE, STATS_LINE, "[WRN] x", "[ERR] y", "[FTL] z",
             "  {\"a\": 1}", "", "random text", "[INF]no-space"]
    assert web_log_lines(lines) == [INF_LINE, STATS_LINE, "[WRN] x", "[ERR] y", "[FTL] z"]


def test_the_feed_log_tail_shows_no_raw_row_or_finding(tmp_path):
    from app import feedview
    plant_web_logs(tmp_path)
    logs = feedview.stage_logs(tmp_path)
    assert logs["web"] == [INF_LINE, STATS_LINE]
    text = json.dumps(logs)
    assert PLANTED_COOKIE not in text and EXTRACTED not in text


def test_the_feed_shows_nothing_for_web_when_nothing_is_left(tmp_path):
    from app import feedview
    (tmp_path / "httpx.log").write_text(json.dumps(HTTPX_ROW) + "\n")
    assert "web" not in feedview.stage_logs(tmp_path)


def test_the_status_log_tail_shows_no_raw_row_or_finding(tmp_path, monkeypatch):
    from app import manager as m
    run_dir = tmp_path / "lab" / "20261201_230000"
    run_dir.mkdir(parents=True)
    plant_web_logs(run_dir)
    os.utime(run_dir / "web-pass-a.log", (time.time() + 5, time.time() + 5))      # the newest: the one tailed
    mgr = m.ScanManager.__new__(m.ScanManager)
    mgr.runs_root = tmp_path
    monkeypatch.setattr(m.ScanManager, "_run_dir", lambda self, s, r: run_dir)
    monkeypatch.setattr(m.ScanManager, "status", lambda self, s, r: {"current_stage": "web"})
    tail = mgr.log_tail("lab", "20261201_230000")
    assert tail.splitlines() == [INF_LINE, STATS_LINE]
    os.utime(run_dir / "httpx.log", (time.time() + 9, time.time() + 9))           # now a raw row file is the newest
    assert mgr.log_tail("lab", "20261201_230000") == ""                           # nothing to tail: nothing shown


def test_live_web_events_come_from_the_results_file_with_four_fields_only(tmp_path):
    from app import livestep
    (tmp_path / "httpx.log").write_text("")
    (tmp_path / "httpx.json").write_text(json.dumps(HTTPX_ROW) + "\n")
    devices = [{"id": "192.0.2.5"}]
    from datetime import datetime, timezone
    ev = livestep.events(tmp_path, devices, datetime(2026, 12, 1, 17, 0, tzinfo=timezone.utc),
                         now=datetime(2026, 12, 1, 18, 30, tzinfo=timezone.utc).timestamp())
    web = [e for e in ev if e["kind"] == "web"]
    assert len(web) == 1 and set(web[0]) == {"t", "kind", "device", "port", "status", "server"}
    assert (web[0]["port"], web[0]["status"], web[0]["server"]) == (80, 200, "BaseHTTP/0.6 Python/3.9.23")
    assert PLANTED_COOKIE not in json.dumps(ev)


def test_live_never_reads_the_raw_log_rows(tmp_path):
    from app import livestep
    from datetime import datetime, timezone
    (tmp_path / "httpx.log").write_text(json.dumps(HTTPX_ROW) + "\n")       # an older run: rows in the log only
    ev = livestep.events(tmp_path, [{"id": "192.0.2.5"}], datetime(2026, 12, 1, 17, 0, tzinfo=timezone.utc),
                         now=datetime(2026, 12, 1, 18, 30, tzinfo=timezone.utc).timestamp())
    assert not [e for e in ev or [] if e["kind"] == "web"]


# ---- 383: the console sweeps a run whose engine never reached its own run end --------------------------------------------

def plant_raw(run_dir: Path, rel: str = "nuclei/dev1-a.jsonl") -> Path:
    path = run_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(RAW_HIT) + "\n")
    (run_dir / "httpx.json").write_text(json.dumps(HTTPX_ROW) + "\n")
    with open(run_dir / _guard.NUCLEI_OUTPUTS, "a") as f:
        f.write(f"{rel}\nhttpx.json\n")
    return path


def other_run(site_dir: Path, run_id: str = "20261112_140000") -> tuple[Path, dict]:
    """Run B in the same site: its own raw listed file; returns what must stay byte- and time-identical."""
    b = site_dir / run_id
    b.mkdir()
    raw = plant_raw(b)
    return b, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (raw, b / "httpx.json")}


def test_the_sweep_helper_cleans_the_own_run_only_and_counts_failures(tmp_path, monkeypatch):
    from app import manager as m
    site = tmp_path / "lab"
    a = site / "20261112_145000"
    a.mkdir(parents=True)
    raw_a = plant_raw(a)
    with open(a / _guard.NUCLEI_OUTPUTS, "a") as f:            # a listed line that leaves the folder
        f.write("../20261112_140000/nuclei/dev1-a.jsonl\n")
    b, kept = other_run(site)
    assert m.sweep_run_raw(tmp_path, a) == 0
    assert json.loads(raw_a.read_text()) == RAW_HIT_KEPT and PLANTED_COOKIE not in (a / "httpx.json").read_text()
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in kept} == kept
    plant_raw(a)
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda p: (_ for _ in ()).throw(OSError("No space left")))
    assert m.sweep_run_raw(tmp_path, a) == 2                    # never raised
    audit = [json.loads(l) for l in (site / "audit.jsonl").read_text().splitlines()]
    assert [r["result"] for r in audit] == ["SCRUB-FAILED", "SCRUB-FAILED"]
    assert all(r["run"] == a.name and "No space left" in r["reason"] for r in audit)


def test_the_sweep_helper_never_raises(tmp_path, monkeypatch):
    from app import manager as m
    a = tmp_path / "lab" / "20261112_145000"
    a.mkdir(parents=True)
    plant_raw(a)
    monkeypatch.setattr(_guard, "sweep_listed", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    assert m.sweep_run_raw(tmp_path, a) == 0


def test_the_count_lands_in_run_json(tmp_path, monkeypatch):
    from app import manager as m
    from scanengine.run import RunState, StageState
    a = tmp_path / "lab" / "20261112_145000"
    a.mkdir(parents=True)
    plant_raw(a)
    RunState(id=a.name, range="r", profile="p", started="x", scanner_ip=None, privileged=False, state="stopped",
             stages={"web": StageState("stopped", counts={"urls": 2, "raw_scrub_failed": 5})}).save(a)
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda p: (_ for _ in ()).throw(OSError("disk full")))
    m.record_run_raw(tmp_path, a)
    assert RunState.load(a).stages["web"].counts == {"urls": 2, "raw_scrub_failed": 2}
    monkeypatch.undo()
    m.record_run_raw(tmp_path, a)
    assert RunState.load(a).stages["web"].counts == {"urls": 2}        # all clean now: no count left


from test_manager import RUN_ID, SITE, alive, harness, request, runs_root, wait_until  # noqa: E402,F401


def test_a_forced_stop_on_run_a_sweeps_a_and_never_touches_run_b(harness, runs_root, monkeypatch):
    from app import manager as m
    # the stop sequence's own sweep: the watcher's died-alone sweep (which may also see a killed engine) is off here
    monkeypatch.setattr(m.ScanManager, "_sweep_died_alone", lambda self, site, run_id: None)
    h = harness(env={"FAKE_IGNORE_SIGINT": "1"}, stop_grace=1)
    h.manager.start(request(stages=["discover", "web"]))
    a = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (a / "tool-pgids").is_file())
    raw_a = plant_raw(a)
    with open(a / _guard.NUCLEI_OUTPUTS, "a") as f:
        f.write("../20261112_140000/nuclei/dev1-a.jsonl\n")
    b, kept = other_run(runs_root / SITE)
    assert h.manager.stop(SITE, RUN_ID) is True
    assert json.loads(raw_a.read_text()) == RAW_HIT_KEPT
    assert PLANTED_COOKIE not in (a / "httpx.json").read_text()
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in kept} == kept


def test_an_engine_that_died_alone_is_swept(harness, runs_root, tmp_path):
    gate = tmp_path / "die-now"
    h = harness(env={"FAKE_DIE_ALONE": str(gate)})
    h.manager.start(request(stages=["discover", "web"]))
    a = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (a / "tool-pgids").is_file())
    raw_a = plant_raw(a)
    b, kept = other_run(runs_root / SITE)
    gate.write_text("")
    assert wait_until(lambda: h.manager._active is None, timeout=15)   # the watcher frees the slot (active() goes at exit)
    assert json.loads(raw_a.read_text()) == RAW_HIT_KEPT        # swept before the slot was free
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in kept} == kept


def test_an_engine_that_ended_its_run_is_not_swept_again(harness, runs_root, monkeypatch):
    """Its own run end swept (cli.py); the watcher sweeps only a run.json still `running` (died alone)."""
    from app import manager as m
    seen = []
    monkeypatch.setattr(m, "sweep_run_raw", lambda root, run_dir: seen.append(run_dir) or 0)
    h = harness(env={"FAKE_FINISH": "1"})
    h.manager.start(request())
    assert wait_until(lambda: h.manager._active is None, timeout=15)   # the watcher frees the slot (active() goes at exit)
    assert seen == []


def test_the_pipeline_records_the_count_after_the_web_stage(tmp_path):
    """The wiring: run_pipeline asks the guard once the web stage has ended, and only then (not after ports)."""
    from helpers import FakeGuard, make_ctx
    from test_pipeline import new_state, setup
    from scanengine.pipeline import run_pipeline
    from scanengine.stages import StageResult
    run = setup(tmp_path)
    guard = FakeGuard(run)
    asked = []
    guard.raw_left = lambda: asked.append(True) or 3
    ok = lambda ctx: StageResult("done", counts={"n": 1})       # noqa: E731
    state = run_pipeline(new_state(["discover", "ports", "web"]), make_ctx(run, guard=guard), {},
                         registry={"discover": ok, "ports": ok, "web": ok})
    assert state.stages["web"].counts["raw_scrub_failed"] == 3 and asked == [True]
    assert "raw_scrub_failed" not in state.stages["ports"].counts
    assert RunState.load(run).stages["web"].counts["raw_scrub_failed"] == 3


from scanengine.run import RunState, StageState  # noqa: E402
from test_manager import plant_run  # noqa: E402


def test_a_stop_of_a_run_whose_engine_already_died_sweeps_it(runs_root):
    from app.manager import ScanManager
    a = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")})
    (a / "engine.pid").write_text("0\n")
    raw_a = plant_raw(a)
    b, kept = other_run(runs_root / SITE)
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    assert json.loads(raw_a.read_text()) == RAW_HIT_KEPT and PLANTED_COOKIE not in (a / "httpx.json").read_text()
    assert RunState.load(a).state == "stopped"
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in kept} == kept


# ---- 383 r1 (safety-reviewer b8dc926e SHOULD-1..3, NIT-2) ---------------------------------------------------------------

def _raw(raw_a: Path, run_dir: Path) -> bool:
    return json.loads(raw_a.read_text()) == RAW_HIT and PLANTED_COOKIE in (run_dir / "httpx.json").read_text()


def test_r1_a_forced_stop_with_a_tool_still_alive_sweeps_nothing(harness, runs_root, monkeypatch):
    """SHOULD-1 (MB): the stop sequence sweeps only once the engine AND its tools are gone (pen Q1)."""
    from app import manager as m
    monkeypatch.setattr(m.ScanManager, "_sweep_died_alone", lambda self, site, run_id: None)
    monkeypatch.setattr(m.ScanManager, "_tools_gone", lambda self, run_dir: False)
    h = harness(env={"FAKE_IGNORE_SIGINT": "1"}, stop_grace=1)
    h.manager.start(request(stages=["discover", "web"]))
    a = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (a / "tool-pgids").is_file())
    raw_a = plant_raw(a)
    h.manager.stop(SITE, RUN_ID)
    assert _raw(raw_a, a)


def test_r1_a_forced_stop_counts_what_it_could_not_clean_in_run_json(harness, runs_root, monkeypatch):
    """SHOULD-1 (MO): 388(b) 'the Stop path too', through a real forced Stop: the count lands in run.json's web stage."""
    from app import manager as m
    monkeypatch.setattr(m.ScanManager, "_sweep_died_alone", lambda self, site, run_id: None)
    h = harness(env={"FAKE_IGNORE_SIGINT": "1"}, stop_grace=1)
    h.manager.start(request(stages=["discover", "web"]))
    a = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (a / "tool-pgids").is_file())
    plant_raw(a)
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda p: (_ for _ in ()).throw(OSError("No space left")))
    assert h.manager.stop(SITE, RUN_ID) is True
    assert RunState.load(a).stages["web"].counts.get("raw_scrub_failed") == 2


def test_r1_a_dead_engine_stop_with_a_tool_still_alive_sweeps_nothing(runs_root, monkeypatch):
    """SHOULD-1 (MC)."""
    from app.manager import ScanManager
    monkeypatch.setattr(ScanManager, "_tools_gone", lambda self, run_dir: False)
    a = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")})
    (a / "engine.pid").write_text("0\n")
    raw_a = plant_raw(a)
    ScanManager(runs_root).stop(SITE, RUN_ID)
    assert _raw(raw_a, a)


def test_r1_an_engine_that_died_alone_with_a_tool_still_alive_is_not_swept(harness, runs_root, tmp_path, monkeypatch):
    """SHOULD-1 (MA): the watcher's died-alone sweep waits for the run's tools too."""
    from app import manager as m
    monkeypatch.setattr(m.ScanManager, "_tools_gone", lambda self, run_dir: False)
    gate = tmp_path / "die-now"
    h = harness(env={"FAKE_DIE_ALONE": str(gate)})
    h.manager.start(request(stages=["discover", "web"]))
    a = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (a / "tool-pgids").is_file())
    raw_a = plant_raw(a)
    gate.write_text("")
    assert wait_until(lambda: h.manager._active is None, timeout=15)
    assert _raw(raw_a, a)


def test_r1_a_quickstart_call_that_died_alone_is_swept_by_its_watcher(runs_root):
    """SHOULD-1 (MD): the one-click Scan's watcher (_watch_quickstart) sweeps a child that exited with its run.json
    still `running` (engine.pid = the child's pid, as cli.py writes it); the slot is freed after (the order is not pinned here)."""
    import subprocess
    from app.manager import ScanManager
    a = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")})
    raw_a = plant_raw(a)
    b, kept = other_run(runs_root / SITE)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
    (a / "engine.pid").write_text(f"{child.pid}\n")
    mgr = ScanManager(runs_root)
    slot = {"proc": child, "run_id": RUN_ID, "kind": "quickstart", "site": None}
    mgr._active = slot
    mgr._watch_quickstart(slot)
    assert json.loads(raw_a.read_text()) == RAW_HIT_KEPT and PLANTED_COOKIE not in (a / "httpx.json").read_text()
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in kept} == kept


def test_r1_a_console_restart_over_a_dead_engine_sweeps_its_run(runs_root, monkeypatch):
    """SHOULD-2 (probe P2): recover() marks the run interrupted and, its tools gone, sweeps it (a later Stop finds
    nothing running); a scrub it cannot do is counted; a tool still alive is left alone; run B never touched."""
    from app.manager import ScanManager
    a = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")})
    (a / "engine.pid").write_text("999999\n")
    raw_a = plant_raw(a)
    b, kept = other_run(runs_root / SITE)
    assert RUN_ID in ScanManager(runs_root).recover()
    assert RunState.load(a).state == "interrupted"
    assert json.loads(raw_a.read_text()) == RAW_HIT_KEPT and PLANTED_COOKIE not in (a / "httpx.json").read_text()
    assert "raw_scrub_failed" not in RunState.load(a).stages["web"].counts
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in kept} == kept


def test_r1_a_console_restart_counts_a_failed_sweep_and_waits_for_live_tools(runs_root, monkeypatch):
    from app.manager import ScanManager
    a = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")})
    (a / "engine.pid").write_text("999999\n")
    raw_a = plant_raw(a)
    monkeypatch.setattr(ScanManager, "_tools_gone", lambda self, run_dir: False)
    ScanManager(runs_root).recover()
    assert _raw(raw_a, a) and RunState.load(a).state == "interrupted"
    monkeypatch.undo()
    b = plant_run(runs_root, "20261112_150000", state="running", stages={"web": StageState(state="running")})
    (b / "engine.pid").write_text("999999\n")
    plant_raw(b)
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda p: (_ for _ in ()).throw(OSError("No space left")))
    ScanManager(runs_root).recover()
    assert RunState.load(b).stages["web"].counts.get("raw_scrub_failed") == 2


def test_r1_a_fifo_at_a_listed_path_never_hangs_the_sweep(tmp_path):
    """SHOULD-3 (probe P6): a FIFO (or any non-regular file) at a listed results path is a counted SCRUB-FAILED, at
    once, never a read that waits for a writer (the Stop request thread and the watcher both sweep)."""
    import threading
    from app import manager as m
    site = tmp_path / "lab"
    a = site / "20261112_145000"
    a.mkdir(parents=True)
    raw_a = plant_raw(a)
    os.mkfifo(a / "nuclei.jsonl")
    with open(a / _guard.NUCLEI_OUTPUTS, "a") as f:
        f.write("nuclei.jsonl\n")
    got = []
    t = threading.Thread(target=lambda: got.append(m.sweep_run_raw(tmp_path, a)), daemon=True)
    t.start()
    t.join(5)
    if t.is_alive():                                           # free the blocked reader before failing
        os.close(os.open(a / "nuclei.jsonl", os.O_WRONLY | os.O_NONBLOCK))
        pytest.fail("the sweep blocked on a FIFO")
    assert got == [1] and json.loads(raw_a.read_text()) == RAW_HIT_KEPT      # the rest still swept
    audit = [json.loads(l) for l in (site / "audit.jsonl").read_text().splitlines()]
    assert [r["result"] for r in audit] == ["SCRUB-FAILED"] and "not a regular file" in audit[0]["reason"]


def test_r1_a_link_at_a_results_path_is_not_followed(tmp_path):
    target = tmp_path / "elsewhere.jsonl"
    target.write_text(json.dumps(RAW_HIT) + "\n")
    link = tmp_path / "nuclei.jsonl"
    link.symlink_to(target)
    with pytest.raises(OSError):
        _guard.scrub_raw_output(link)
    assert json.loads(target.read_text()) == RAW_HIT


# ---- 383 r2 (pen ruling on 389 NIT-1; critical r1 NIT-2) ----------------------------------------------------------------

# httpx v1.12.0 -irh, as seen on 127.0.0.1 (reviews-verbatim/next383-r2-httpx-cookie-joiner-kit.txt): one string, ", "
KIT_JOINED = ("a=1; Path=/; Expires=Wed, 02 Dec 2026 07:28:00 GMT; HttpOnly, b=2; Expires=Wed, 02-Dec-2026 07:28:00 GMT; "
              "Secure, c=x,S3CRETv4lue==; Path=/")


@pytest.mark.parametrize("cookie, want", [
    ("sid=x,S3CRETv4lue==", ["sid="]),                                           # a bare comma in a value: one cookie
    ("sid=x,S3CRETv4lue==; Path=/", ["sid=; path=/"]),
    ("id=1; Expires=Wed, 02 Dec 2026 07:28:00 GMT; Secure", ["id=; secure"]),     # IMF-fixdate Expires
    ("id=1; Expires=Wed, 02-Dec-2026 07:28:00 GMT; Secure", ["id=; secure"]),     # the dashed (RFC 850-like) Expires
    (KIT_JOINED, ["a=; httponly; path=/", "b=; secure", "c=; path=/"]),          # three cookies as httpx joins them
    ("PLANTED, VALUE", []), ("PLANTED", []), ("a b=PLANTED", []),                # no token name directly before "="
    ("=v", []), ("; ", []), (["=v", "b=2"], ["b="]), ("=v; Secure", []),         # an empty name: dropped (was NIT-2's "=")
    # critical r2 SHOULD-1: the RFC 6265 token class (not "anything but ;,= and space") and the exact ", " joiner (not
    # ",\s+") are pinned
    ("sid=x, /S3CRET=1", ["sid="]), ("{S3CRET}=1", []), ("sid=x,  S3CRET=1", ["sid="]), ("sid=x,\tS3CRET=1", ["sid="]),
])
def test_r2_only_a_token_name_followed_by_equals_is_kept_and_the_rule_is_idempotent(cookie, want):
    row = {**HTTPX_ROW, "header": {**HTTPX_ROW["header"], "set_cookie": cookie}}
    once = _guard.drop_cookie_values(json.dumps(row).encode())
    assert json.loads(once)["header"]["set_cookie"] == want
    assert "S3CRET" not in once.decode() and "PLANTED" not in once.decode()
    assert _guard.drop_cookie_values(once) == once                              # a second pass changes nothing
    assert webcarry.header_map(json.loads(once)["header"]) == webcarry.header_map(row["header"])   # same fingerprint


def test_r2_a_fifo_as_the_list_file_never_hangs_the_sweep(tmp_path):
    """Critical r1 NIT-2: the list (nuclei-outputs) is read as a results file is: a FIFO there is an OSError the
    console's sweep counts and audits (a list it cannot read is never "nothing left"), at once, never a read that waits
    for a writer."""
    import threading
    from app import manager as m
    a = tmp_path / "lab" / "20261112_145000"
    a.mkdir(parents=True)
    os.mkfifo(a / _guard.NUCLEI_OUTPUTS)
    got = []
    t = threading.Thread(target=lambda: got.append(m.sweep_run_raw(tmp_path, a)), daemon=True)
    t.start()
    t.join(5)
    if t.is_alive():
        os.close(os.open(a / _guard.NUCLEI_OUTPUTS, os.O_WRONLY | os.O_NONBLOCK))
        pytest.fail("the sweep blocked on a FIFO list")
    assert got == [1]
    audit = [json.loads(l) for l in (tmp_path / "lab" / "audit.jsonl").read_text().splitlines()]
    assert [(r["result"], r["args"]) for r in audit] == [("SCRUB-FAILED", [_guard.NUCLEI_OUTPUTS])]
    assert "not a regular file" in audit[0]["reason"]
