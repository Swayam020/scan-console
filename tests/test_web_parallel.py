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
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import pytest

from helpers import NGINX_TEMPLATE, FakeGuard, make_ctx, make_scope, pass_tree, tool_infos, nuclei_pass_b
from scanengine.guard import QuietRefused, Stopped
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


def urls_of(args):
    return [args[i + 1] for i, a in enumerate(args) if a == "-u"]


def ip_of(url):
    return urlsplit(url).hostname


GATE_WAIT = 60.0        # a hang guard on the event gates below: they fire at once on a sound run


class Play:
    """httpx and nuclei for a web run, safe to call from many threads at once. httpx answers every
    URL it is handed (into its own -o file); a nuclei call writes one finding per -u URL to its own
    -jle file and, for Pass A, a -stats line (10 requests per URL) to its own log. While a nuclei
    call runs, the IPs it names are on the play's ledger: `overlap` lists any IP two calls named at
    once. `barrier` holds the first `barrier.parties` nuclei calls until that many run together;
    `timeout_on` holds (ip, is Pass B) pairs whose call raises what the guard raises once it
    killed a call at its timeout (after writing a partial line); `stop_on` holds IPs whose call
    raises what the guard raises after a Stop, but only once every `stop_after_started` call has
    entered, so a stop cannot race another device's start; `hold_until` holds a named (ip, is
    Pass B) call until its event is set, so a call that must be running when the stop raises
    stays running until the stage has acted on it. Every wait is bounded by GATE_WAIT and fails
    naming the call it waited for, never hanging the suite."""

    def __init__(self, run_dir, barrier=None, timeout_on=(), hold=0.02, stop_on=(),
                 stop_after_started=(), hold_until=None, tech_by_ip=None, same_page=False):
        self.same_page = same_page      # a name serves the very page its address does (B3 shares them)
        self.tech_by_ip = tech_by_ip or {}      # ip -> the tech list httpx reports there
        self.run_dir, self.barrier, self.timeout_on, self.hold = run_dir, barrier, timeout_on, hold
        self.stop_on, self.stop_after_started = stop_on, set(stop_after_started)
        self.hold_until = dict(hold_until or {})
        self.lock = threading.Lock()
        self.running: dict[str, int] = {}
        self.overlap: list[str] = []
        self.started = 0
        self.max_running = 0
        self.now = 0
        self.nuclei: list[tuple[list[str], str]] = []   # (args, log) of every nuclei call, in order
        self.entered: dict[tuple[str, bool], threading.Event] = {}   # (ip, is Pass B) -> entered
        self.gate_failures: list[str] = []   # a gate that timed out; the test asserts this stays empty

    def _wait(self, event: threading.Event, what: str) -> None:
        if not event.wait(GATE_WAIT):
            self.gate_failures.append(f"waited {GATE_WAIT:g} s for {what}")
            raise AssertionError(self.gate_failures[-1])

    def __call__(self, tool, args, log):
        urls = urls_of(args)
        out = self.run_dir / args[args.index("-o" if tool == "httpx" else "-jle") + 1]
        if tool == "httpx":
            out.write_text("".join(json.dumps(hx_row(
                u, ip_of(u), port=urlsplit(u).port, scheme=urlsplit(u).scheme)
                | ({"tech": self.tech_by_ip[ip_of(u)]} if ip_of(u) in self.tech_by_ip else {})
                | ({"title": args[args.index("-sni") + 1]} if "-sni" in args and not self.same_page
                   else {})) + "\n"
                for u in urls))
            return 0
        ips = {ip_of(u) for u in urls}
        pass_b = nuclei_pass_b(args)
        with self.lock:
            self.nuclei.append((list(args), log))
            self.started += 1
            wait = self.barrier is not None and self.started <= self.barrier.parties
            for ip in ips:
                if self.running.get(ip):
                    self.overlap.append(ip)
                self.running[ip] = self.running.get(ip, 0) + 1
                self.entered.setdefault((ip, pass_b), threading.Event()).set()
            self.now += 1
            self.max_running = max(self.max_running, self.now)
        try:
            if ips & set(self.stop_on):
                for key in self.stop_after_started:
                    with self.lock:
                        entered = self.entered.setdefault(key, threading.Event())
                    self._wait(entered, f"{key[0]} Pass {'B' if key[1] else 'A'} to start")
                raise Stopped("run was stopped")
            if wait:
                self.barrier.wait()
            for key, gate in self.hold_until.items():
                if key[0] in ips and key[1] == pass_b:
                    self._wait(gate, f"{key[0]} Pass {'B' if key[1] else 'A'} to return")
            time.sleep(self.hold)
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


def run_web(tmp_path, play, names=(), intensity=SCALE, table=TABLE, tweak=None, quiet=None):
    """`tweak(tree)` may change the fixture templates tree before the stage reads it. `quiet`, a set,
    is the guard's quiet set the play grows when its race lands (624d1)."""
    versions_json(tmp_path, table)
    guard = FakeGuard(tmp_path, handler=play)
    if quiet is not None:
        guard.quiet_set = lambda: frozenset(quiet)
    tree = pass_tree(tmp_path / "tpl")
    if tweak is not None:
        tweak(tree)
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, names=names, profile={"nuclei": True},
                   tools=tool_infos("nuclei", "httpx"), intensity=intensity, templates_dir=tree)
    return guard, web.run(ctx)


class RefuseOnce:
    """624d1's race shape: the first `tool` call `match` accepts marks its address quiet and is refused
    by the gate before any process; every later call is the wrapped play's. The mark lands between the
    stage's filter and the vet, exactly as the guard's quiet gate sees it."""

    def __init__(self, play, tool: str, ip: str, quiet: set, match=lambda args: True):
        self.play, self.tool, self.ip, self.quiet, self.match = play, tool, ip, quiet, match
        self.done = False

    def __call__(self, tool, args, log):
        if not self.done and tool == self.tool and self.match(args):
            self.done = True
            self.quiet.add(self.ip)
            raise QuietRefused(f"{self.ip}: the device is quiet: no further checks")
        return self.play(tool, args, log)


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
        by_ip.setdefault(ip_of(urls_of(a)[0]), []).append(nuclei_pass_b(a))
    assert by_ip == {"192.0.2.4": [False], "192.0.2.7": [False, True]}
    assert result.counts["timed_out"] == ["192.0.2.4"]
    assert result.state == "failed"
    assert result.reason == "timed out after 120 min: 192.0.2.4"
    merged = [json.loads(line) for line in (tmp_path / "nuclei.jsonl").read_text().splitlines()]
    assert sorted((o["template-id"], o["ip"]) for o in merged) == [
        ("a-check", "192.0.2.4"), ("a-check", "192.0.2.4"),
        ("a-check", "192.0.2.7"), ("b-check", "192.0.2.7")]
    assert "pass_b_timed_out" not in result.counts


def test_a_stop_in_one_device_raises_and_no_device_calls_again(tmp_path, monkeypatch):
    """A call that raises (a Stop, a refusal) ends the stage with that exception, once the calls
    already running return, and no device makes another call: .7's Pass A was running when .4's
    call raised, so .7 returns its Pass A and its Pass B never starts. Both orderings are events,
    never sleeps: .4 raises only once .7's Pass A has entered the fake, and .7's Pass A returns
    only once the stage has set its abort (the pool's shutdown, which web.run reaches after
    abort.set() and which joins the calls already running)."""
    aborted = threading.Event()

    class GatePool(ThreadPoolExecutor):
        def shutdown(self, wait=True, *, cancel_futures=False):
            aborted.set()       # on the stop path web.run leaves as_completed after abort.set()
            return super().shutdown(wait=wait, cancel_futures=cancel_futures)

    monkeypatch.setattr(web, "ThreadPoolExecutor", GatePool)
    play = Play(tmp_path, stop_on={"192.0.2.4"},
                stop_after_started={("192.0.2.7", False)},
                hold_until={("192.0.2.7", False): aborted})
    with pytest.raises(Stopped):
        run_web(tmp_path, play, table={ip: TABLE[ip] for ip in ("192.0.2.4", "192.0.2.7")})
    assert play.now == 0          # the stage raised only once .7's running call had returned
    assert not play.gate_failures, play.gate_failures     # a held call's timeout is never swallowed
    assert sorted((ip_of(urls_of(a)[0]), nuclei_pass_b(a)) for a, _l in nuclei_calls(play)) == [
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
    """The web counts a scale run records (Pass A's v3 rule and Pass B's, with the map digest)."""
    from scanengine.nuclei_pass_b import PASS_B_RULE, load_tag_map, tag_map_sha256
    from scanengine.webcarry import PASS_A_SPLIT_RULE
    from test_webcarry import TPL
    digest = tag_map_sha256(load_tag_map()[0])
    return {"findings": 0, "pass_a_rule": PASS_A_SPLIT_RULE, "pass_a_map_sha256": digest,
            "pass_b_rule": PASS_B_RULE, "pass_b_map_sha256": digest} | TPL


def test_a_today_run_does_not_carry_from_a_scale_baseline(tmp_path):
    """Scale's Pass B ran only httpx's tech templates: today's -as coverage must run afresh."""
    run_dir = setup(tmp_path, base_lines=[nl("a")], web_counts=scale_counts())
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    ctx = ctx_for(run_dir, guard)               # today
    result = web.run(ctx)
    assert result.counts["carried"] == 0
    assert "Pass A rule" in result.counts["carry_note"]    # v3 baseline, v2 run (R21)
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


def test_all_carried_under_scale_says_not_run_for_the_unmapped_counts_too(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a")], web_counts=scale_counts())
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    ctx = ctx_for(run_dir, guard)
    ctx.intensity = guard.intensity = SCALE
    c = web.run(ctx).counts
    assert c["pass_b_services_without_tags"] == web.ALL_CARRIED, c.get("carry_note")
    assert c["pass_b_unmapped_tech"] == c["pass_b_unmapped_templates"] == web.ALL_CARRIED
    assert c["pass_b_as_fallback"] == web.ALL_CARRIED


# ---- Task 12: B2 wired under scale, B3 one scan per identical page ----------------------------

PRODUCT_NGINX = "http/exposures/configs/nginx-only.yaml"
PRODUCT_PYTHON = "http/exposures/configs/python-only.yaml"
TWO_TECH = {"192.0.2.4": ["Nginx"], "192.0.2.7": ["Python"]}
TWO_DEVICES = {"192.0.2.4": [(443, "https", True)], "192.0.2.7": [(8080, "http", False)]}


def with_products(tree):
    for rel, tag in ((PRODUCT_NGINX, "nginx"), (PRODUCT_PYTHON, "python")):
        (tree / rel).write_text(f"id: x\ninfo:\n  name: x\n  severity: info\n  tags: {tag}\n")


def pass_a_t(args):
    return [args[i + 1] for i, a in enumerate(args) if a == "-t"]


def pass_a_calls(play):
    return {ip_of(urls_of(a)[0]): pass_a_t(a) for a, _log in play.nuclei if not nuclei_pass_b(a)}


def test_scale_pass_a_per_job_split(tmp_path):
    """scale: every call's Pass A -t list is pass_a_template_paths for that call's own tech; the
    run says A-recommended/v8, the digest of the map it split with, and the union it selected."""
    from scanengine.nuclei_pass_b import load_tag_map, tag_map_sha256
    tag_map = load_tag_map()[0]
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web(tmp_path, play, table=TWO_DEVICES, tweak=with_products)
    tree = tmp_path / "tpl"
    calls = pass_a_calls(play)
    assert calls["192.0.2.4"] == pass_a_template_paths(["Nginx"], tree, tag_map=tag_map)
    assert calls["192.0.2.7"] == pass_a_template_paths(["Python"], tree, tag_map=tag_map)
    assert calls["192.0.2.4"] != calls["192.0.2.7"]
    counts = result.counts
    assert counts["pass_a_rule"] == "A-recommended/v14"   # NEXT 346/416: v10 -> v12; 564b: -> v14
    assert counts["pass_a_map_sha256"] == tag_map_sha256(tag_map)
    assert counts["pass_a_templates_selected"] == len(set(calls["192.0.2.4"]) | set(calls["192.0.2.7"]))
    assert result.state == "done"


def test_scale_fallback_uses_full_pass_a_and_v2(tmp_path, monkeypatch):
    """R18 fallback (no usable tag map): Pass A is main's full list on every call, recorded v2."""
    monkeypatch.setattr(web, "load_tag_map", lambda path=None: ({}, "tag map unreadable: test"))
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web(tmp_path, play, table=TWO_DEVICES, tweak=with_products)
    assert all(t == [p for p in pass_a_template_paths()] for t in pass_a_calls(play).values())
    assert result.counts["pass_a_rule"] == "A-recommended/v13"   # NEXT 346/416: v9 -> v11; 564b: -> v13
    assert result.counts["pass_a_map_sha256"] is None
    assert result.counts["pass_b_fallback"]


def test_pass_a_missing_counts_paths_once(tmp_path, monkeypatch):
    """A template path the tree lacks is counted once for the stage, however many calls would
    have carried it."""
    monkeypatch.setattr(web, "load_tag_map", lambda path=None: ({}, "tag map unreadable: test"))
    missing = pass_a_template_paths()[-1]
    play = Play(tmp_path)
    _g, result = run_web(tmp_path, play, table=TWO_DEVICES,
                         tweak=lambda tree: (tree / missing).unlink())
    assert len(pass_a_calls(play)) == 2
    assert result.counts["pass_a_missing"] == 1
    assert all(missing not in t for t in pass_a_calls(play).values())


def test_today_argv_unchanged(tmp_path):
    """today keeps the one global -t list on every call and v2 with no map digest."""
    play = Play(tmp_path)
    _g, result = run_web(tmp_path, play, table=TWO_DEVICES, intensity=TODAY, tweak=with_products)
    assert [pass_a_t(a) for a, _l in play.nuclei if not nuclei_pass_b(a)] == [pass_a_template_paths()]
    assert result.counts["pass_a_rule"] == "A-recommended/v13"   # NEXT 346/416: v9 -> v11; 564b: -> v13
    assert result.counts["pass_a_map_sha256"] is None


# B3 -------------------------------------------------------------------------------------------

def test_same_fingerprint_same_ipport_scanned_once():
    a, b, c = "http://192.0.2.4:80", "https://192.0.2.4:80", "http://192.0.2.7:80"
    to_scan, shared = web.dedupe_by_fingerprint([a, b, c], {a: "f1", b: "f1", c: "f1"})
    assert to_scan == [a, c]                      # first in urls order is scanned; .7 is another device
    assert shared == {a: [b]}


def test_different_port_never_deduped():
    a, b = "http://192.0.2.4:80", "http://192.0.2.4:8080"
    assert web.dedupe_by_fingerprint([a, b], {a: "f1", b: "f1"}) == ([a, b], {})


def test_none_fingerprint_never_deduped():
    a, b = "http://192.0.2.4:80", "https://192.0.2.4:80"
    assert web.dedupe_by_fingerprint([a, b], {a: None, b: None}) == ([a, b], {})
    assert web.dedupe_by_fingerprint([a, b], {}) == ([a, b], {})


def test_findings_copied_with_shared_from(tmp_path):
    """The name URL and the plain URL on 192.0.2.4:443 serve the same page: one call scans the
    plain URL, the name gets no call; its findings are copies under the name URL, tagged, and its
    service record says it was fully checked in this run (so the next run can carry it)."""
    table = {"192.0.2.4": [(443, "https", True)]}
    play = Play(tmp_path, same_page=True)
    _g, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.4",)),), table=table)
    assert all(not any(NAME in a_ for a_ in a) for a, _l in play.nuclei)
    assert {tuple(urls_of(a)) for a, _l in play.nuclei} == {("https://192.0.2.4:443",)}
    merged = [json.loads(line) for line in (tmp_path / "nuclei.jsonl").read_text().splitlines()]
    shared = sorted((o["template-id"], o["matched-at"], o["ip"], o["shared_from"])
                    for o in merged if "shared_from" in o)
    assert shared == [(t, f"https://{NAME}:443/x", "192.0.2.4", "https://192.0.2.4:443")
                      for t in ("a-check", "b-check")]
    assert len(merged) == 4 and result.counts["findings"] == 4
    assert result.counts["shared"] == 1
    rec = json.loads((tmp_path / "web-services.json").read_text())[f"https://{NAME}:443"]
    assert rec["checked_in"] == tmp_path.name and rec["carried_from"] is None


def test_repeated_url_never_shares_with_itself():
    """A name on two addresses is listed twice in `urls`: the repeat is neither scanned twice nor
    shared with itself."""
    a, b, n = "https://192.0.2.4:443", "https://192.0.2.5:443", "https://name.example:443"
    to_scan, shared = web.dedupe_by_fingerprint([a, b, n, n], {a: "f1", b: "f2", n: "f1"},
                                                {n: "192.0.2.4"})
    assert to_scan == [a, b] and shared == {a: [n]}
    assert web.dedupe_by_fingerprint([a, n, n], {a: "f1", n: "f1"}, {n: "192.0.2.4"}) == (
        [a], {a: [n]})
    assert web.dedupe_by_fingerprint([a, a], {a: "f1"}) == ([a], {})


def test_name_on_two_addresses_findings_not_doubled(tmp_path):
    """The name sits on .3 and .4, every page identical: no finding is written twice, no line
    shares a page with its own URL, and `shared` counts only distinct URLs."""
    play = Play(tmp_path, same_page=True)
    _g, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),))
    merged = [json.loads(line) for line in (tmp_path / "nuclei.jsonl").read_text().splitlines()]
    assert not any(o.get("shared_from") == o["matched-at"].rsplit("/", 1)[0] for o in merged)
    keys = [(o["template-id"], o["matched-at"], o["ip"]) for o in merged]
    assert len(keys) == len(set(keys)) and result.counts["findings"] == len(keys)
    assert result.counts.get("shared", 0) <= 1


# --- TECHWAF-1 (Swayam 24 Nov): tech-detect and waf-detect on every split Pass A call, never twice ----

def test_scale_split_runs_the_detect_templates_on_every_call(tmp_path):
    from scanengine.nuclei_pass_a import PASS_A_DETECT
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web(tmp_path, play, table=TWO_DEVICES, tweak=with_products)
    calls = pass_a_calls(play)
    assert calls and all(set(PASS_A_DETECT) <= set(t) for t in calls.values())
    assert result.counts["pass_a_rule"] == "A-recommended/v14"   # NEXT 346/416: v10 -> v12; 564b: -> v14


def test_today_and_the_fallback_leave_them_to_pass_b_as(tmp_path, monkeypatch):
    """Their Pass B is nuclei -as, which runs both detect templates itself: no second copy."""
    from scanengine.nuclei_pass_a import PASS_A_DETECT
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    run_web(tmp_path, play, table=TWO_DEVICES, intensity=TODAY, tweak=with_products)
    assert all(not set(PASS_A_DETECT) & set(t) for t in pass_a_calls(play).values())
    monkeypatch.setattr(web, "load_tag_map", lambda path=None: ({}, "tag map unreadable: test"))
    play2 = Play(tmp_path / "fb", tech_by_ip=TWO_TECH)
    (tmp_path / "fb").mkdir()
    run_web(tmp_path / "fb", play2, table=TWO_DEVICES, tweak=with_products)
    assert all(not set(PASS_A_DETECT) & set(t) for t in pass_a_calls(play2).values())


def test_a_passb3_as_device_drops_them_from_its_pass_a(tmp_path, monkeypatch):
    """PASSB-3: an unrecognised name over the cap gets -as as its Pass B, so its Pass A drops the two."""
    from scanengine.nuclei_pass_a import PASS_A_DETECT
    monkeypatch.setattr(web, "PASS_B_TAG_MAX", 0)

    def zebra(tree):
        with_products(tree)
        (tree / "http" / "zebra-x.yaml").write_text("id: z\ninfo:\n  name: z\n  severity: info\n  tags: zebra\n")

    play = Play(tmp_path, tech_by_ip={"192.0.2.4": ["Nginx"], "192.0.2.7": ["Zebra"]})
    _g, result = run_web(tmp_path, play, table=TWO_DEVICES, tweak=zebra)
    calls = pass_a_calls(play)
    assert set(PASS_A_DETECT) <= set(calls["192.0.2.4"])
    assert not set(PASS_A_DETECT) & set(calls["192.0.2.7"])
    assert result.counts["pass_b_as_fallback"]


class PrewarmGuard(FakeGuard):
    """A FakeGuard with the real Guard's NEXT 110 F1 pre-warm: it notes when it was asked (before or
    after which nuclei call) and says it took `seconds`, or raises `raises`."""

    def __init__(self, run_dir, handler, seconds=3.21, raises=None):
        super().__init__(run_dir, handler=handler)
        self.seconds, self.raises = seconds, raises
        self.prewarmed_after: list[int] = []        # how many nuclei calls had run at each pre-warm

    def prewarm_outside_fetch(self) -> float:
        self.prewarmed_after.append(sum(1 for t, _a in self.calls if t == "nuclei"))
        if self.raises is not None:
            raise self.raises
        return self.seconds

    def outside_fetch_counts(self) -> dict:
        return {"outside_fetch_entries": 2255, "outside_fetch_unreadable": 0, "outside_fetch_walked": 14018}


def run_web_prewarm(tmp_path, play, intensity=SCALE, **kw):
    versions_json(tmp_path, {ip: TABLE[ip] for ip in ("192.0.2.4", "192.0.2.7")})
    guard = PrewarmGuard(tmp_path, play, **kw)
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, profile={"nuclei": True},
                   tools=tool_infos("nuclei", "httpx"), intensity=intensity,
                   templates_dir=pass_tree(tmp_path / "tpl"))
    return guard, web.run(ctx)


@pytest.mark.parametrize("intensity", [SCALE, TODAY], ids=["scale", "today"])
def test_the_outside_fetch_list_is_prewarmed_once_before_any_nuclei_call(tmp_path, intensity):
    """NEXT 110 F1: the web stage builds or checks the outside-fetch list once, before the first
    nuclei call (so no nuclei slot waits on a cold build), and its seconds are in the counts."""
    play = Play(tmp_path)
    guard, result = run_web_prewarm(tmp_path, play, intensity=intensity)
    assert nuclei_calls(play)
    assert guard.prewarmed_after == [0]
    assert result.counts["outside_fetch_prewarm_s"] == 3.21
    assert result.counts["outside_fetch_entries"] == 2255 and result.counts["outside_fetch_unreadable"] == 0   # NEXT 130
    # the stage looks the method up by name (a FakeGuard has none): the real guard must have it
    from scanengine.guard import Guard
    assert callable(getattr(Guard, "prewarm_outside_fetch", None))


def test_a_refused_prewarm_ends_the_stage_before_any_nuclei_call(tmp_path):
    """NEXT 110 F1: a pre-warm the guard refuses (no list, no nuclei) is raised like a refused call,
    and no nuclei call runs."""
    from scanengine.grammar import Refused
    play = Play(tmp_path)
    with pytest.raises(Refused, match="nuclei not run"):
        run_web_prewarm(tmp_path, play, raises=Refused("nuclei not run: test"))
    assert nuclei_calls(play) == []


# NEXT 352: the web stage drops every listed template FILE from its Pass A and Pass B -t lists before it builds a call
# (the guard's -t belt would refuse it), counts what it removed, and makes no call that is left with no -t.
class SafetyGuard(PrewarmGuard):
    """A PrewarmGuard whose run list excludes `excluded` (the real guard's excluded_templates)."""

    def __init__(self, run_dir, handler, excluded=()):
        super().__init__(run_dir, handler)
        self.excluded = frozenset(excluded)

    def excluded_templates(self) -> frozenset:
        assert self.prewarmed_after, "asked for the list before it was made"
        return self.excluded


PYTHON_DETECT = "http/technologies/python-detect.yaml"        # a Pass B template no Pass A list holds


def run_web_safety(tmp_path, play, excluded=(), intensity=SCALE, table=TWO_DEVICES):
    versions_json(tmp_path, table)
    guard = SafetyGuard(tmp_path, play, excluded=excluded)
    tree = with_products_tree(tmp_path / "tpl")
    (tree / PYTHON_DETECT).write_text("id: x\ninfo:\n  name: x\n  severity: info\n  tags: tech,python\n")
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, profile={"nuclei": True}, tools=tool_infos("nuclei", "httpx"),
                   intensity=intensity, templates_dir=tree)
    return guard, web.run(ctx)


def with_products_tree(root):
    tree = pass_tree(root)
    with_products(tree)
    return tree


def calls_by(play):
    """(ip, pass) -> the call's -t list, for every nuclei call."""
    return {(ip_of(urls_of(a)[0]), "b" if nuclei_pass_b(a) else "a"): pass_a_t(a) for a, _l in play.nuclei}


def test_listed_files_are_dropped_from_pass_a_and_pass_b_and_counted(tmp_path):
    before = Play(tmp_path / "before", tech_by_ip=TWO_TECH)
    (tmp_path / "before").mkdir()
    run_web_safety(tmp_path / "before", before)
    plain = calls_by(before)
    assert plain[("192.0.2.4", "b")] and PRODUCT_NGINX in plain[("192.0.2.4", "a")]
    excluded = {PRODUCT_NGINX, *plain[("192.0.2.4", "b")]}
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web_safety(tmp_path, play, excluded=excluded)
    got = calls_by(play)
    assert not [t for ts in got.values() for t in ts if t in excluded]
    assert got[("192.0.2.4", "a")] == [t for t in plain[("192.0.2.4", "a")] if t not in excluded]
    assert ("192.0.2.4", "b") not in got                                              # nothing left: no Pass B call
    assert got[("192.0.2.7", "a")] == plain[("192.0.2.7", "a")]
    assert got.get(("192.0.2.7", "b")) == plain.get(("192.0.2.7", "b"))
    assert result.counts["listed_removed_pass_a"] == 1
    assert result.counts["listed_removed_pass_b"] == len(set(plain[("192.0.2.4", "b")]))
    assert result.state == "done"


def test_a_pass_a_call_left_with_no_template_is_not_made_and_its_pass_b_still_runs(tmp_path):
    before = Play(tmp_path / "before", tech_by_ip=TWO_TECH)
    (tmp_path / "before").mkdir()
    run_web_safety(tmp_path / "before", before)
    plain = calls_by(before)
    excluded = set(plain[("192.0.2.7", "a")])
    assert PYTHON_DETECT in plain[("192.0.2.7", "b")] and PYTHON_DETECT not in excluded
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web_safety(tmp_path, play, excluded=excluded)
    got = calls_by(play)
    assert ("192.0.2.7", "a") not in got
    assert got[("192.0.2.7", "b")] == [t for t in plain[("192.0.2.7", "b")] if t not in excluded]
    assert result.counts["listed_emptied_pass_a"] == 1
    assert result.state == "done"


def test_today_keeps_its_directories_and_counts_the_listed_files_inside_them(tmp_path):
    """today's Pass A hands nuclei whole directories (-et filters inside them); a listed explicit file is dropped, and both
    kinds count as removed. Pass B is -as there (nuclei picks; -et filters), so nothing to drop."""
    from scanengine.nuclei_pass_a import PASS_A_API_DOCS
    excluded = {PASS_A_API_DOCS[0], PRODUCT_NGINX, "http/cves/2020/not-in-pass-a.yaml"}
    play = Play(tmp_path)
    _g, result = run_web_safety(tmp_path, play, excluded=excluded, intensity=TODAY)
    a_lists = [pass_a_t(a) for a, _l in play.nuclei if not nuclei_pass_b(a)]
    assert a_lists and all(t == [p for p in pass_a_template_paths() if p != PASS_A_API_DOCS[0]] for t in a_lists)
    assert "http/exposures/configs" in a_lists[0]
    assert result.counts["listed_removed_pass_a"] == 2 and result.counts["listed_removed_pass_b"] == 0


def test_no_listed_template_means_main_s_calls_and_zero_counts(tmp_path):
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web_safety(tmp_path, play)
    assert result.counts["listed_removed_pass_a"] == 0 and result.counts["listed_removed_pass_b"] == 0
    assert result.counts["listed_emptied_pass_a"] == 0
    assert not [k for k in result.counts if k.startswith("safety_")]       # r0 NIT-3: the list is outside-fetch + safety


def test_the_web_counts_record_the_template_filter(tmp_path):
    from scanengine import outside_fetch
    play = Play(tmp_path, tech_by_ip=TWO_TECH)
    _g, result = run_web_safety(tmp_path, play)
    assert result.counts["template_filter"] == outside_fetch.filter_id()


# --- 624d1 (§4.3): the QuietRefused race at the web stage's httpx and nuclei sites, under today ----------------

QUIET_IP = "192.0.2.7"


def calls_with_log(guard, tool):
    return [(args, log) for (t, args), log in zip(guard.calls, guard.logs) if t == tool]


def test_today_httpx_plain_race_drops_the_quiet_url_and_recalls_once(tmp_path):
    quiet: set = set()
    play = RefuseOnce(Play(tmp_path), "httpx", QUIET_IP, quiet,
                      match=lambda args: "-sni" not in args)
    guard, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),),
                            intensity=TODAY, quiet=quiet)
    plain = [args for args, _log in calls_with_log(guard, "httpx") if "-sni" not in args]
    assert len(plain) == 2, plain                                     # ONE re-call
    assert any(QUIET_IP in u for u in urls_of(plain[0]))
    assert not any(QUIET_IP in u for u in urls_of(plain[1]))
    assert result.state == "done", result
    assert {"item": QUIET_IP, "why": "quiet"} in (result.counts.get("not_checked") or [])


def test_today_nuclei_race_drops_the_quiet_url_and_recalls_once(tmp_path):
    quiet: set = set()
    play = RefuseOnce(Play(tmp_path), "nuclei", QUIET_IP, quiet,
                      match=lambda args: any(QUIET_IP in str(a) for a in args))
    guard, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),),
                            intensity=TODAY, quiet=quiet)
    plain_a = [args for args, log in calls_with_log(guard, "nuclei")
               if log == web.PASS_A_LOG and not nuclei_pass_b(args)]
    assert len(plain_a) == 2, plain_a                                 # ONE re-call
    assert any(QUIET_IP in u for u in urls_of(plain_a[0]))
    assert not any(QUIET_IP in u for u in urls_of(plain_a[1]))
    assert result.state == "done", result
    assert {"item": QUIET_IP, "why": "quiet"} in (result.counts.get("not_checked") or [])


# --- MINOR-3 (624d1): a today job whose Pass A was not run gets no Pass B ---------------------------

class RefusePlainPassA(Play):
    """The race at today's plain Pass A call: before the call runs it marks QUIET_IP quiet and takes
    the clock past RECALL_FLOOR of the call's ceiling, so the re-call is not started (why no_time)."""

    def __init__(self, run_dir, quiet, clock, **kw):
        super().__init__(run_dir, **kw)
        self.quiet, self.clock, self.refused = quiet, clock, False

    def __call__(self, tool, args, log):
        if not self.refused and tool == "nuclei" and log == web.PASS_A_LOG:
            self.refused = True
            self.quiet.add(QUIET_IP)
            self.clock[0] += web.NUCLEI_TIMEOUT - 30    # under RECALL_FLOOR: no re-call
            raise QuietRefused(f"{QUIET_IP}: the device is quiet: no further checks")
        return super().__call__(tool, args, log)


def test_today_a_job_whose_pass_a_was_not_run_gets_no_pass_b(tmp_path, monkeypatch):
    """MINOR-3, review probe W2: the plain Pass A call's race leaves under 60 s of its ceiling, so no
    re-call is made (its kept URLs read no_time) and, under today, that job's Pass B is not made
    either (on main a failed Pass A never got one). The name job is unaffected: its Pass B runs."""
    quiet: set = set()
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    play = RefusePlainPassA(tmp_path, quiet, clock)
    guard, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),),
                            intensity=TODAY, quiet=quiet)
    calls = calls_with_log(guard, "nuclei")
    assert [log for _a, log in calls if log == web.PASS_A_LOG] == [web.PASS_A_LOG]   # no re-call
    assert not [log for _a, log in calls if log == web.PASS_B_LOG]                    # no plain Pass B
    assert f"web-pass-a-{NAME}.log" in [log for _a, log in calls]
    assert f"web-pass-b-{NAME}.log" in [log for _a, log in calls]
    rows = result.counts.get("not_checked") or []
    assert {"item": "192.0.2.4", "why": "no_time"} in rows
    assert {"item": QUIET_IP, "why": "quiet"} in rows
    assert result.state == "done", result


# --- MINOR-5 (624d1): the race at the httpx name-call site and at scale's nuclei Pass B ------------

def test_httpx_name_call_race_drops_the_quiet_probe_and_recalls_once(tmp_path):
    """MINOR-5: the race at the name call's own httpx site (today): the quiet address's probe is left
    out of the ONE re-call and read not checked, and the stage goes on."""
    quiet: set = set()
    play = RefuseOnce(Play(tmp_path), "httpx", "192.0.2.3", quiet,
                      match=lambda args: "-sni" in args)
    guard, result = run_web(tmp_path, play, names=((NAME, ("192.0.2.3", "192.0.2.4")),),
                            intensity=TODAY, quiet=quiet)
    name = [args for args, log in calls_with_log(guard, "httpx") if "-sni" in args]
    assert len(name) == 2, name                                       # ONE re-call
    assert any(ip_of(u) == "192.0.2.3" for u in urls_of(name[0]))
    assert not any(ip_of(u) == "192.0.2.3" for u in urls_of(name[1]))
    assert {"item": "192.0.2.3", "why": "quiet"} in (result.counts.get("not_checked") or [])
    assert result.state == "done", result


class RefuseDevicePassB(Play):
    """The race at one scale device's Pass B call: before it runs it marks the device quiet and
    refuses it. Every URL that call asked names that address, so the re-read leaves nothing to
    re-call and the device's turn ends."""

    def __init__(self, run_dir, quiet, ip, **kw):
        super().__init__(run_dir, **kw)
        self.quiet, self.refuse_ip, self.refused = quiet, ip, False

    def __call__(self, tool, args, log):
        if (not self.refused and tool == "nuclei" and nuclei_pass_b(args)
                and log == f"nuclei/{self.refuse_ip}-b.log"):
            self.refused = True
            self.quiet.add(self.refuse_ip)
            raise QuietRefused(f"{self.refuse_ip}: the device is quiet: no further checks")
        return super().__call__(tool, args, log)


def test_scale_a_device_pass_b_race_ends_its_turn_and_the_other_device_runs(tmp_path):
    """MINOR-5: under scale a device's Pass B race is one attempt, no re-call (every URL it asked
    names the quiet address); the device is read not checked, and the other device's Pass B runs."""
    quiet: set = set()
    play = RefuseDevicePassB(tmp_path, quiet, "192.0.2.4")
    guard, result = run_web(tmp_path, play, table=TWO_DEVICES, quiet=quiet)
    calls = calls_with_log(guard, "nuclei")
    b4 = [args for args, log in calls if log == "nuclei/192.0.2.4-b.log"]
    assert len(b4) == 1, b4                                           # no re-call
    assert "nuclei/192.0.2.7-b.log" in [log for _a, log in calls]    # the other device's Pass B
    assert {"item": "192.0.2.4", "why": "quiet"} in (result.counts.get("not_checked") or [])
    assert result.state == "done", result
