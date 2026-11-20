"""The web stage's nuclei passes per device, devices in parallel (scan-speed Task 8, spec 6.5 A).

Under `today` (1 nuclei slot) the stage makes exactly main's calls: one plain call over every
address plus one call per name. Under `scale` every nuclei call is one device (one IP): its plain
call and one call per (name, address), run one after another inside one pool task, so a device
sees one call at a time, while the devices run side by side. FakeGuard only, documentation
addresses only: no tool runs.
"""
import json
import subprocess
import threading
import time
from urllib.parse import urlsplit

import pytest

from helpers import NGINX_TEMPLATE, FakeGuard, make_ctx, make_scope, pass_tree, tool_infos
from scanengine.guard import Stopped
from scanengine.intensity import SCALE, TODAY, Intensity, resolve_intensity
from scanengine.nuclei_pass_a import pass_a_template_paths
from scanengine.stages import web
from test_stages import ADMIN, NAME, hx_row, stats_line, versions_json
from test_web_incremental import ctx_for, nuclei_urls, player, setup
from test_webcarry import hx, nl

# .4 and .7 belong to the site outright, .50 is fragile; .3 is in scope only through a name
SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.50/32"]).narrowed(
    ["192.0.2.4/32", "192.0.2.7/32", "192.0.2.50/32"])
TABLE = {"192.0.2.3": [(443, "https", True)],
         "192.0.2.4": [(443, "https", True), (80, "http", False)],
         "192.0.2.7": [(8080, "http", False)],
         "192.0.2.50": [(80, "http", False)]}
TPL_ARGS = [a for path in pass_a_template_paths() for a in ("-t", path)]
PB_ARGS = ["-t", NGINX_TEMPLATE]       # Pass B for httpx's "Nginx" (every URL the Play answers)


def urls_of(args):
    return [args[i + 1] for i, a in enumerate(args) if a == "-u"]


def ip_of(url):
    return urlsplit(url).hostname


class Play:
    """httpx and nuclei for a web run, safe to call from many threads at once. httpx answers every
    URL it is handed (into its own -o file); a nuclei call writes one finding per -u URL to its own
    -jle file and, for Pass A, a -stats line (10 requests per URL) to its own log. While a nuclei
    call runs, the IPs it names are on the play's ledger: `overlap` lists any IP two calls named at
    once. `barrier` holds the first `barrier.parties` nuclei calls until that many run together;
    `timeout_on` holds (ip, is Pass B) pairs whose call raises what the guard raises once it
    killed a call at its timeout (after writing a partial line); `stop_on` holds IPs whose call
    raises what the guard raises after a Stop, at once; `hold_on` gives some IPs a longer hold."""

    def __init__(self, run_dir, barrier=None, timeout_on=(), hold=0.02, stop_on=(), hold_on=None):
        self.run_dir, self.barrier, self.timeout_on, self.hold = run_dir, barrier, timeout_on, hold
        self.stop_on, self.hold_on = stop_on, hold_on or {}
        self.lock = threading.Lock()
        self.running: dict[str, int] = {}
        self.overlap: list[str] = []
        self.started = 0
        self.max_running = 0
        self.now = 0
        self.nuclei: list[tuple[list[str], str]] = []   # (args, log) of every nuclei call, in order

    def __call__(self, tool, args, log):
        urls = urls_of(args)
        out = self.run_dir / args[args.index("-o" if tool == "httpx" else "-jle") + 1]
        if tool == "httpx":
            out.write_text("".join(json.dumps(hx_row(
                u, ip_of(u), port=urlsplit(u).port, scheme=urlsplit(u).scheme)) + "\n"
                for u in urls))
            return 0
        ips = {ip_of(u) for u in urls}
        with self.lock:
            self.nuclei.append((list(args), log))
            self.started += 1
            wait = self.barrier is not None and self.started <= self.barrier.parties
            for ip in ips:
                if self.running.get(ip):
                    self.overlap.append(ip)
                self.running[ip] = self.running.get(ip, 0) + 1
            self.now += 1
            self.max_running = max(self.max_running, self.now)
        try:
            if ips & set(self.stop_on):
                raise Stopped("run was stopped")
            if wait:
                self.barrier.wait()
            time.sleep(max([self.hold] + [self.hold_on.get(ip, 0) for ip in ips]))
            pass_b = "-stats" not in args
            out.write_text("".join(json.dumps(
                {"template-id": "b-check" if pass_b else "a-check",
                 "info": {"severity": "info", "name": "x"}, "host": u, "ip": ip_of(u),
                 "port": str(urlsplit(u).port), "matched-at": u + "/x"}) + "\n" for u in urls))
            if not pass_b:
                (self.run_dir / log).write_text(stats_line(10 * len(urls)))
            if any((ip, pass_b) in self.timeout_on for ip in ips):
                raise subprocess.TimeoutExpired("nuclei", 0)
            return 0
        finally:
            with self.lock:
                for ip in ips:
                    self.running[ip] -= 1
                self.now -= 1


def run_web(tmp_path, play, names=(), intensity=SCALE, table=TABLE):
    versions_json(tmp_path, table)
    guard = FakeGuard(tmp_path, handler=play)
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, names=names, profile={"nuclei": True},
                   tools=tool_infos("nuclei", "httpx"), intensity=intensity,
                   templates_dir=pass_tree(tmp_path / "tpl"))
    return guard, web.run(ctx)


def nuclei_calls(play):
    return play.nuclei


def test_today_argv_equals_main(tmp_path):
    """1 nuclei slot: main's calls byte for byte, in main's order. One plain call over every
    address the site owns, one call per name over every address it resolved to, Pass A for each,
    then Pass B for each, with main's file and log names; no per-device folder."""
    pin = ["-H", f"Host: {NAME}", "-sni", NAME]
    plain = ["-u", "https://192.0.2.4:443", "-u", "http://192.0.2.4:80",
             "-u", "http://192.0.2.7:8080"]
    named = ["-u", "https://192.0.2.3:443", "-u", "https://192.0.2.4:443",
             "-u", "http://192.0.2.4:80"]
    play = Play(tmp_path)
    guard, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),),
                            intensity=TODAY)
    assert nuclei_calls(play) == [
        (plain + TPL_ARGS + ["-jle", "nuclei-pass-a.jsonl", "-stats", "-si", "30", "-nc"],
         "web-pass-a.log"),
        (named + pin + TPL_ARGS + ["-jle", f"nuclei-pass-a-{NAME}.jsonl", "-stats", "-si", "30",
                                   "-nc"], f"web-pass-a-{NAME}.log"),
        (plain + ["-as", "-jle", "nuclei-pass-b.jsonl", "-nc"], "web-pass-b.log"),
        (named + pin + ["-as", "-jle", f"nuclei-pass-b-{NAME}.jsonl", "-nc"],
         f"web-pass-b-{NAME}.log")]
    assert [t for t, _a in guard.calls if t == "nuclei"] == ["nuclei"] * 4
    assert guard.timeouts[-4:] == [web.NUCLEI_TIMEOUT] * 4
    assert not (tmp_path / "nuclei").exists()
    assert result.state == "done" and "timed_out" not in result.counts


def test_one_call_per_device(tmp_path):
    """scale: every nuclei call's -u URLs name one IP; each device gets its plain call and one
    call per (name, address) it is pinned to, each with its own file and log under nuclei/; the
    fragile host gets none; and the devices run side by side (the first three calls, one per
    device, are all running at once or the barrier breaks)."""
    play = Play(tmp_path, barrier=threading.Barrier(3, timeout=10))
    _guard, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),))
    calls = nuclei_calls(play)
    assert calls and all(len({ip_of(u) for u in urls_of(a)}) == 1 for a, _log in calls)
    assert not any("192.0.2.50" in u for a, _l in calls for u in urls_of(a))
    jobs = {(a[a.index("-jle") + 1], log, tuple(urls_of(a)), f"Host: {NAME}" in a)
            for a, log in calls}
    assert jobs == {
        (f"nuclei/192.0.2.3-{NAME}-a.jsonl", f"nuclei/192.0.2.3-{NAME}-a.log",
         ("https://192.0.2.3:443",), True),
        (f"nuclei/192.0.2.3-{NAME}-b.jsonl", f"nuclei/192.0.2.3-{NAME}-b.log",
         ("https://192.0.2.3:443",), True),
        ("nuclei/192.0.2.4-a.jsonl", "nuclei/192.0.2.4-a.log",
         ("https://192.0.2.4:443", "http://192.0.2.4:80"), False),
        ("nuclei/192.0.2.4-b.jsonl", "nuclei/192.0.2.4-b.log",
         ("https://192.0.2.4:443", "http://192.0.2.4:80"), False),
        (f"nuclei/192.0.2.4-{NAME}-a.jsonl", f"nuclei/192.0.2.4-{NAME}-a.log",
         ("https://192.0.2.4:443", "http://192.0.2.4:80"), True),
        (f"nuclei/192.0.2.4-{NAME}-b.jsonl", f"nuclei/192.0.2.4-{NAME}-b.log",
         ("https://192.0.2.4:443", "http://192.0.2.4:80"), True),
        ("nuclei/192.0.2.7-a.jsonl", "nuclei/192.0.2.7-a.log", ("http://192.0.2.7:8080",), False),
        ("nuclei/192.0.2.7-b.jsonl", "nuclei/192.0.2.7-b.log", ("http://192.0.2.7:8080",), False)}
    assert len(calls) == 8 and play.max_running >= 3
    assert result.state == "done"


def test_device_with_names_never_two_calls_at_once(tmp_path):
    """A device with three web ports and two names has three jobs (its plain call and one per
    name), six calls with Pass B: never two of them at once, in order (every Pass A, then every
    Pass B), while the other devices' calls overlap them."""
    table = {"192.0.2.4": [(443, "https", True), (80, "http", False), (8443, "https", True)],
             "192.0.2.7": [(8080, "http", False)]}
    play = Play(tmp_path, barrier=threading.Barrier(2, timeout=10), hold=0.05)
    _guard, result = run_web(tmp_path, play, table=table, names=(
        (NAME, ("192.0.2.4",)), (ADMIN, ("192.0.2.4",))))
    on_4 = [(a[a.index("-jle") + 1]) for a, _l in nuclei_calls(play)
            if ip_of(urls_of(a)[0]) == "192.0.2.4"]
    assert on_4 == ["nuclei/192.0.2.4-a.jsonl", f"nuclei/192.0.2.4-{NAME}-a.jsonl",
                    f"nuclei/192.0.2.4-{ADMIN}-a.jsonl", "nuclei/192.0.2.4-b.jsonl",
                    f"nuclei/192.0.2.4-{NAME}-b.jsonl", f"nuclei/192.0.2.4-{ADMIN}-b.jsonl"]
    assert play.overlap == []
    assert play.max_running >= 2                 # .7 ran beside .4, not after it
    assert result.state == "done"


def test_findings_merged_from_per_device_files(tmp_path):
    """Every device's own Pass A and Pass B files are merged into nuclei.jsonl, a name call's
    lines under the name URL with `ip` still its address, and Pass A's estimate is summed over
    every call's own log."""
    _guard, result = run_web(tmp_path, Play(tmp_path), names=((NAME, ("192.0.2.3",)),))
    assert sorted(p.name for p in (tmp_path / "nuclei").glob("*.jsonl")) == [
        f"192.0.2.3-{NAME}-a.jsonl", f"192.0.2.3-{NAME}-b.jsonl", "192.0.2.4-a.jsonl",
        "192.0.2.4-b.jsonl", "192.0.2.7-a.jsonl", "192.0.2.7-b.jsonl"]
    merged = [json.loads(line) for line in (tmp_path / "nuclei.jsonl").read_text().splitlines()]
    got = sorted((o["template-id"], o["matched-at"], o["ip"]) for o in merged)
    assert got == sorted(
        [(t, f"https://{NAME}:443/x", "192.0.2.3") for t in ("a-check", "b-check")]
        + [(t, u + "/x", ip_of(u)) for t in ("a-check", "b-check")
           for u in ("https://192.0.2.4:443", "http://192.0.2.4:80", "http://192.0.2.7:8080")])
    assert result.counts["findings"] == 8
    assert result.counts["pass_a_total_requests"] == 40           # 10 per URL, 4 URLs
    assert result.counts["pass_a_requests_per_service"] == 10
    assert result.state == "done"


def test_one_device_timeout_others_complete(tmp_path):
    """A device whose Pass A call ran past NUCLEI_TIMEOUT gets no further call, and no other
    device is held up by it: they run both passes, their findings and the timed-out call's
    partial lines are merged, the device is named in `timed_out` and in the reason, and the stage
    fails (the run is then `partial`)."""
    play = Play(tmp_path, timeout_on={("192.0.2.4", False)})
    table = {ip: TABLE[ip] for ip in ("192.0.2.4", "192.0.2.7")}
    _guard, result = run_web(tmp_path, play, table=table)
    by_ip = {}
    for a, _l in nuclei_calls(play):
        by_ip.setdefault(ip_of(urls_of(a)[0]), []).append("-stats" not in a)
    assert by_ip == {"192.0.2.4": [False], "192.0.2.7": [False, True]}
    assert result.counts["timed_out"] == ["192.0.2.4"]
    assert result.state == "failed"
    assert result.reason == "timed out after 120 min: 192.0.2.4"
    merged = [json.loads(line) for line in (tmp_path / "nuclei.jsonl").read_text().splitlines()]
    assert sorted((o["template-id"], o["ip"]) for o in merged) == [
        ("a-check", "192.0.2.4"), ("a-check", "192.0.2.4"),
        ("a-check", "192.0.2.7"), ("b-check", "192.0.2.7")]
    assert "pass_b_timed_out" not in result.counts


def test_a_stop_in_one_device_raises_and_no_device_calls_again(tmp_path):
    """A call that raises (a Stop, a refusal) ends the stage with that exception, once the calls
    already running return, and no device makes another call: .7's Pass A was running, its Pass B
    never starts."""
    play = Play(tmp_path, stop_on={"192.0.2.4"}, hold_on={"192.0.2.7": 0.5})
    with pytest.raises(Stopped):
        run_web(tmp_path, play, table={ip: TABLE[ip] for ip in ("192.0.2.4", "192.0.2.7")})
    assert sorted((ip_of(urls_of(a)[0]), "-stats" not in a) for a, _l in nuclei_calls(play)) == [
        ("192.0.2.4", False), ("192.0.2.7", False)]


def test_pool_size_follows_slots(tmp_path):
    """No more devices at once than the run's nuclei slots (web_devices_parallel)."""
    two, _notes = resolve_intensity(Intensity(preset="scale", web_devices_parallel=2))
    versions_json(tmp_path, {f"192.0.2.{n}": [(80, "http", False)] for n in (4, 5, 7, 8, 9)})
    play = Play(tmp_path, barrier=threading.Barrier(2, timeout=10), hold=0.05)
    guard = FakeGuard(tmp_path, handler=play)
    result = web.run(make_ctx(tmp_path, guard, scope=make_scope(["192.0.2.0/24"]),
                              profile={"nuclei": True}, tools=tool_infos("nuclei", "httpx"),
                              intensity=two, templates_dir=pass_tree(tmp_path / "tpl")))
    assert len(nuclei_calls(play)) == 10 and play.max_running == 2
    assert result.state == "done"


def scale_counts():
    """The web counts a scale run records (its Pass B rule and tag-map digest)."""
    from scanengine.nuclei_pass_a import PASS_A_RULE
    from scanengine.nuclei_pass_b import PASS_B_RULE, load_tag_map, tag_map_sha256
    from test_webcarry import TPL
    return {"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_RULE,
            "pass_b_map_sha256": tag_map_sha256(load_tag_map())} | TPL


def test_a_today_run_does_not_carry_from_a_scale_baseline(tmp_path):
    """Scale's Pass B ran only httpx's tech templates: today's -as coverage must run afresh."""
    run_dir = setup(tmp_path, base_lines=[nl("a")], web_counts=scale_counts())
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    ctx = ctx_for(run_dir, guard)               # today
    result = web.run(ctx)
    assert result.counts["carried"] == 0
    assert "Pass B rule" in result.counts["carry_note"]
    assert len(nuclei_urls(guard)) == 2


def test_carried_device_gets_no_call(tmp_path):
    """Incremental carry under scale: the unchanged device (.2) gets no nuclei call at all and its
    findings are carried; the changed one (.3) gets its own two calls."""
    run_dir = setup(tmp_path, base_lines=[nl("a"), nl("old-b", ip="192.0.2.3")],
                    web_counts=scale_counts())
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3", title="changed")],
                   {("http://192.0.2.3:80", False): [nl("new-b", ip="192.0.2.3")]})
    ctx = ctx_for(run_dir, guard)
    ctx.intensity = guard.intensity = SCALE
    nginx = ctx.templates_dir / NGINX_TEMPLATE      # Pass B's input for httpx's "Nginx"
    nginx.parent.mkdir(parents=True, exist_ok=True)
    nginx.write_text("id: n\ninfo:\n  name: x\n  severity: info\n  tags: nginx\n")
    result = web.run(ctx)
    assert nuclei_urls(guard) == [["http://192.0.2.3:80"], ["http://192.0.2.3:80"]]
    assert [a[a.index("-jle") + 1] for t, a in guard.calls if t == "nuclei"] == [
        "nuclei/192.0.2.3-a.jsonl", "nuclei/192.0.2.3-b.jsonl"]
    merged = [json.loads(line) for line in (run_dir / "nuclei.jsonl").read_text().splitlines()]
    assert {o["template-id"]: o.get("carried_from") for o in merged} == {
        "new-b": None, "a": "20261113_100000"}
    assert result.counts["carried"] == 1 and result.state == "done"
