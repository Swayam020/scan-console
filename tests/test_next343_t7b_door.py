"""NEXT 343 T7b (spec v6 §2.2-2.5, §3; v6.1 §B4-B6, §C, §D.3; pen T7B-DESIGN-3D Q1-Q6 + adds (1)-(2);
briefs/next343-t7b-design-ui3.md): the guard's one door for a tier nuclei call, on the real Guard with a fake wire.

- `Guard.tiernuclei(ip, port, paths)` is the ONLY way nuclei reaches a tiered address; `vet`/`call` keep refusing every
  deep call on a fragile address (#10, I15 unchanged). The door builds the argv itself.
- D.3: each path maps by exact string to an entry of the guard's own run list (tierfilter.build_allowlist, once per run,
  into a fresh 0700 folder); tierfilter.vet re-hashes the copy; tiers.entry_allowed with the guard's own basis. One bad
  path refuses the whole call, the REFUSED line naming the path and why (Q6).
- -omit-raw: a local help probe once per run (Q2); no line, a raise or a timeout = no tier nuclei this run, recorded.
- The health check and the call under one hold of the device; after the slot the argv, the -u address (the very ip the
  basis was read for), the check (passed, <= 30 s old, after the last deep step) and the basis are checked again.
- B4 (an internal error's final check), B5 (a baseline stop counts), B6 (slow baseline), the run-wide stop.
Fakes only: no socket opens, no real nuclei (one test starts a shell script that sleeps). Documentation addresses only."""
import ast
import dataclasses
import functools
import inspect
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from helpers import make_scope
from scanengine import guard as guard_mod
from scanengine import healthjudge as hj
from scanengine import lightwire, tierfilter, tiers
from scanengine.grammar import GRAMMARS, Ctx, Refused
from scanengine.guard import Guard, Stopped, TierSources
from scanengine.lightwire import CheckAnswer, LightAnswer
from test_autofragile import write_run
from test_next343_t7a_guard import REPO, RULES, STANDARD

INF, EMB, TF, LA = tiers.INFRASTRUCTURE, tiers.EMBEDDED, tiers.TRULY_FRAGILE, tiers.LEAVE_ALONE
FIX = REPO / "tests" / "fixtures" / "next343-t12"
T1, T2 = "http/cves/2024/CVE-2024-0012.yaml", "http/cves/2025/CVE-2025-0108.yaml"
V = {"paloalto": "Palo Alto Networks", "fortinet": "Fortinet, Inc.", "zyxel": "Zyxel Communications Corporation",
     "draytek": "DrayTek Corp.", "hikvision": "Hangzhou Hikvision Digital Technology Co.,Ltd.",
     "tplink": "TP-LINK TECHNOLOGIES CO.,LTD."}
PFX = {k: f"0030{i:02X}" for i, k in enumerate(V)}
PAN, PAN2, FW, ZYX, DRAY, CAMD, TPL = (f"192.0.2.{n}" for n in (30, 31, 32, 33, 34, 35, 36))
DEVICES = [(PAN, "paloalto", [22, 443, 636]), (PAN2, "paloalto", [22, 443]), (FW, "fortinet", [22, 443]),
           (ZYX, "zyxel", [22, 443]), (DRAY, "draytek", [22, 443]), (CAMD, "hikvision", [80, 554]),
           (TPL, "tplink", [22, 80])]
AUTO = frozenset(ip for ip, _, _ in DEVICES)
HELP = ("Usage:\n   -irr, -include-rr -omit-raw   include request/response pairs [DEPRECATED use -omit-raw]\n"
        "   -or, -omit-raw                omit request/response pairs in the JSON, JSONL, Markdown, and PDF outputs\n")
EXCL = "/x/outside-fetch.list"


def mac(k, n):
    return f"{PFX[k][0:2]}:{PFX[k][2:4]}:{PFX[k][4:6]}:00:00:{n:02x}"


def ok(kind, **kw):
    if kind == "ssh":
        kw.setdefault("banner", b"SSH-2.0-OpenSSH_9.6\r\n")
    if kind == "http":
        kw.setdefault("scheme", "http")
        kw.setdefault("status", 200)
    return LightAnswer(kind=kind, error=None, answered=True, **kw)


def make(tmp_path, nuclei="/fake/nuclei", intensity=None, **over):
    run = tmp_path / "run"
    run.mkdir(parents=True, exist_ok=True)
    hosts = [{"ip": ip, "family": "unix-like", "mac": mac(k, i + 1)} for i, (ip, k, _) in enumerate(DEVICES)]
    write_run(run, hosts, {ip: ps for ip, _, ps in DEVICES})
    csv = tmp_path / "oui.csv"
    csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{PFX[k]},"{v}"\n' for k, v in V.items()))
    kw = dict(rules=RULES, oui=csv, profile=STANDARD, ports_extra=(), mode="slow-deep", fragile_deep=(), ot_light=False)
    scope = make_scope(["192.0.2.0/24"])
    paths = {"ping": "/bin/ping", **({"nuclei": nuclei} if nuclei else {})}
    guard = Guard(Ctx(scope, run, FIX), tmp_path / "audit.jsonl", paths, intensity=intensity,
                  tier_sources=TierSources(**(kw | over)))
    # r2 N-d: `_tier_pick` fails closed when the outside-fetch list was never made; every test's list is stubbed
    # empty unless the test says otherwise.
    guard._exclusion_stats = guard_mod.outside_fetch.ListStats(entries=0, walked=0, unreadable=0)
    return guard


def build(g):
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    return g.tier_plan_build()


@pytest.fixture
def wire(monkeypatch):
    """FRAGILE_TIERS_ON, a fake clock, a fake light-read wire, fake checks (seconds per (ip, port), else 0.02), a help
    probe that shows -omit-raw, the outside-fetch list stubbed."""
    state = {"answers": {}, "t": 1000.0, "check": {}, "probe": (HELP, False), "probes": []}
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    monkeypatch.setattr(guard_mod.lightwire, "tls_ready", lambda: True)
    monkeypatch.setattr(guard_mod, "_light_now", lambda: state["t"])

    def wait(event, seconds):
        state["t"] += seconds
        return event.is_set()
    monkeypatch.setattr(guard_mod, "_light_wait", wait)

    def read(ip, port, kind, **kw):
        if (ip, port, kind) in state["answers"]:
            return state["answers"][(ip, port, kind)]
        if kind == "http" and port == 443:
            return ok("http", scheme="https")
        return ok(kind)
    monkeypatch.setattr(guard_mod.lightwire, "read", read)

    def check(ip, port, kind, **kw):
        got = state["check"].get((ip, port), 0.02)
        if got is None:
            return CheckAnswer(kind=kind, ok=False, error="refused", seconds=0.0, scheme=None)
        return CheckAnswer(kind=kind, ok=True, error=None, seconds=got, scheme=kw.get("https") and "https" or None)
    monkeypatch.setattr(guard_mod.lightwire, "check", check)

    def probe(path, argv, run, limit, env=None):
        state["probes"].append((path, list(argv), limit, env))
        if isinstance(state["probe"], BaseException):
            raise state["probe"]
        return state["probe"]
    monkeypatch.setattr(guard_mod.tools, "_probe", probe)
    return state


def wire_calls(guard):
    """The `g` fixture's fakes for a guard a test builds itself: a `_run` that records and starts nothing, and the
    stubbed outside-fetch list."""
    guard.runs = []

    def fake_run(tool, args, argv, log_name, timeout, left, on_start=None,
                 stdout=None, finish=None, env_extra=None):
        guard.runs.append({"tool": tool, "argv": list(argv), "timeout": timeout, "left": left,
                           "log": log_name, "env_extra": env_extra})
        if on_start is not None:
            on_start()
        hook = getattr(guard, "during", None)
        if hook is not None and tool == "nuclei":
            hook()
        return 0
    guard._run = fake_run
    guard._exclusion_list = lambda: EXCL
    return guard


@pytest.fixture
def g(tmp_path, wire):
    return wire_calls(make(tmp_path))


REAL_RUN_PARAMS = ["tool", "args", "argv", "log_name", "timeout", "left", "on_start", "stdout", "finish", "env_extra"]


def test_the_run_fakes_take_exactly_the_real_run_keywords(g):
    """r3 nit 6: a fake wider (or narrower) than Guard._run can hide a TypeError; pin the real keyword list and the
    fixture fake's signature to it, kinds and defaults included."""
    real = inspect.signature(Guard._run).parameters
    assert list(real) == ["self", *REAL_RUN_PARAMS]
    fake = inspect.signature(g._run).parameters
    assert list(fake) == REAL_RUN_PARAMS
    for name, param in fake.items():
        assert param.kind == real[name].kind and param.default == real[name].default, name


def read_all(g, ip):
    for _, port, kind in sorted((k for k in g._light_plan if k[0] == ip),
                                key=lambda k: (k[1], ["ssh", "tls", "http"].index(k[2]))):
        g.lightread(ip, port, kind)


def ready(g, *ips, port=443):
    """Built, every light read of each device done, the port baselined."""
    if g._tier_plan is None:
        build(g)
    for ip in ips:
        read_all(g, ip)
        g.baseline(ip, port)


def audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


def nuclei_runs(g):
    return [r for r in g.runs if r["tool"] == "nuclei"]


def dest(g):
    return g.ctx.run_dir.resolve() / ".tool-config" / "tier-templates"


def golden(g, ip, port, scheme, names, n=1):
    run = g.ctx.run_dir.resolve()
    out = str(run / f"nuclei-tier-{ip}-{port}-{n}.jsonl")
    ts = [x for name in names for x in ("-t", str(dest(g) / name))]
    return ["/fake/nuclei", "-u", f"{scheme}://{ip}:{port}", *ts, "-jle", out, *GRAMMARS["nuclei"].forced,
            "-et", EXCL, "-dr", "-rl", "2", "-c", "1", "-mhe", "2", "-pt", "http", "-timeout", "5", "-retries", "0"]


# --- the call ------------------------------------------------------------------------------------------------------------
def test_the_door_runs_one_call_with_the_guards_own_argv(g, wire, tmp_path):
    ready(g, PAN)
    rc, out = g.tiernuclei(PAN, 443, [T1, T2])
    assert rc == 0
    (run,) = nuclei_runs(g)
    assert run["argv"] == golden(g, PAN, 443, "https", [T1, T2])
    assert out == run["argv"][run["argv"].index("-jle") + 1]
    assert run["timeout"] == guard_mod.TIER_CALL_S == 60
    assert g._health_last[(PAN, 443)][1] == hj.PASS                    # the door's own check, before the call
    assert (PAN, 443) in g._deep_ports[next(k for k in g._tier_plan if PAN in k)]
    lines = audit(tmp_path)
    allowed = [x for x in lines if x.get("result") == "ALLOWED" and x.get("tool") == "nuclei"]
    assert len(allowed) == 1 and f"https://{PAN}:443" in allowed[0]["args"]


def test_a_second_call_gets_its_own_results_file(g, wire):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    wire["t"] += 1
    g.tiernuclei(PAN, 443, [T2])
    a, b = nuclei_runs(g)
    assert b["argv"] == golden(g, PAN, 443, "https", [T2], n=2) and a["argv"] != b["argv"]


def test_a_lower_intensity_rate_still_wins(g, wire, monkeypatch):
    monkeypatch.setattr(guard_mod, "nuclei_rl", lambda capped: 1)
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    argv = nuclei_runs(g)[0]["argv"]
    assert argv[argv.index("-rl") + 1] == "1"


def test_13a_the_tier_doors_rl_and_its_revet_keep_the_start_rate(tmp_path, wire, monkeypatch):
    """§5 n4 + test 13a: a family cut lowers the per-call -rl (start 4 -> two cuts -> 1), but the tier door keeps
    min(TIER_RPS, start) = 2, and the after-slot re-vet rebuilds the argv from the start values too: cuts that land
    during the wait never turn into an unexplained tier refusal."""
    from scanengine.intensity import Intensity, nuclei_rl
    start = Intensity(16, 10, 8, 1000, 4, 4, 20, 16, preset="scale")
    assert nuclei_rl(start) == 4
    g = wire_calls(make(tmp_path, intensity=start))
    ready(g, PAN)
    orig, cut = g.budget.acquire, []

    def acquire(family, ips, deadline, exclusive=False):
        if family == "nuclei" and not cut:
            cut.append(True)
            g.slow_family("web", "no_answer")      # web_rps 16/4 -> 8/2: a per-call -rl of 2
            g.slow_family("web", "lossy")          # 8/2 -> 4/1: a per-call -rl of 1
        return orig(family, ips, deadline, exclusive)
    monkeypatch.setattr(g.budget, "acquire", acquire)
    rc, _ = g.tiernuclei(PAN, 443, [T1])
    assert rc == 0 and cut
    argv = nuclei_runs(g)[0]["argv"]
    assert argv[argv.index("-rl") + 1] == "2"      # min(TIER_RPS 2, start 4), not the cut 1
    assert nuclei_rl(g.current_intensity()) == 1   # the cut did land, and only the per-call values follow it


def test_the_window_shortens_the_call(g, wire, monkeypatch):
    """r1 N3: a window a few seconds ahead reaches `_run` as its `left` (the tool's timeout is still 60).
    NEXT 573: the guard's clock is pinned, so the seconds left are the window itself however long the call's own
    work takes on a loaded machine (the old `10 < left` assumed under 2 s; the trial took 2.86 s)."""
    ready(g, PAN)
    now = datetime.now(timezone.utc)

    class _Frozen(datetime):
        """guard's `datetime` with `now` pinned; a subclass, so the type and every other class behaviour stay. With no
        `tz` it gives naive local time, as datetime.now() does (NEXT 573 r1: it used to give naive UTC; the VM is IST)."""

        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz) if tz is not None else now.astimezone().replace(tzinfo=None)

    monkeypatch.setattr(guard_mod, "datetime", _Frozen)
    g.not_after = now + timedelta(seconds=12)
    g.tiernuclei(PAN, 443, [T1])
    run = nuclei_runs(g)[0]
    assert run["timeout"] == guard_mod.TIER_CALL_S == 60
    assert 10 < run["left"] <= 12, run["left"]


def test_the_argv_carries_none_of_the_refused_flags(g, wire):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    argv = nuclei_runs(g)[0]["argv"]
    assert not (guard_mod.TIER_REFUSED_FLAGS & set(GRAMMARS["nuclei"].forced))   # r1 N1: the one list, disjoint
    for flag in guard_mod.TIER_REFUSED_FLAGS:
        assert flag not in argv
    assert argv.count("-u") == 1 and argv.count("-omit-raw") == 1 and argv.count("-dr") == 1


# --- refusals at the door (nothing started; audited) ---------------------------------------------------------------------
def refused(g, tmp_path, match, ip=PAN, port=443, paths=(T1,)):
    before = len(nuclei_runs(g))
    with pytest.raises(Refused, match=match):
        g.tiernuclei(ip, port, list(paths) if isinstance(paths, tuple) else paths)
    assert len(nuclei_runs(g)) == before                # this call started nothing
    last = [x for x in audit(tmp_path) if x.get("tool") == guard_mod.TIERNUCLEI][-1]
    assert last["result"] == "REFUSED"
    return last


def test_shadow_mode_refuses_before_anything(g, wire, tmp_path, monkeypatch):
    ready(g, PAN)
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    refused(g, tmp_path, "shadow mode")
    assert wire["probes"] == []


@pytest.mark.parametrize("value", [1, "True", None])
def test_shadow_mode_is_anything_but_the_object_true(g, wire, tmp_path, monkeypatch, value):
    ready(g, PAN)
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    refused(g, tmp_path, "shadow mode")


def test_no_plan_refuses(g, wire, tmp_path):
    refused(g, tmp_path, "no light-read plan")


def test_a_stopped_run_refuses(g, wire):
    ready(g, PAN)
    g.stop()
    with pytest.raises(Stopped):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == []


def test_the_hand_off_held_again_refuses(g, wire, tmp_path):
    ready(g, PAN)
    g.hold_handoff()
    refused(g, tmp_path, "hand-off|withdrawn")


@pytest.mark.parametrize("ip, port", [("192.0.2.030", 443), (" 192.0.2.30", 443), (PAN, "443"), (PAN, 0),
                                      (PAN, 70000), (PAN, True), (None, 443)])
def test_not_an_address_and_a_port_refuses(g, wire, tmp_path, ip, port):
    ready(g, PAN)
    refused(g, tmp_path, "an IPv4 address and a port", ip=ip, port=port)


def test_an_address_off_the_plan_refuses(g, wire, tmp_path):
    ready(g, PAN)
    refused(g, tmp_path, "not a planned|not on the tier plan|not auto-fragile|fragile", ip="192.0.2.99")


def test_a_held_camera_refuses(g, wire, tmp_path):
    build(g)
    refused(g, tmp_path, "leave_alone|embedded checks not switched on yet|not a planned", ip=CAMD, port=80)


def test_a_truly_fragile_device_refuses(g, wire, tmp_path):
    ready(g, PAN)
    g.cap_tiers(TF)
    refused(g, tmp_path, "truly_fragile")


def test_light_reads_not_finished_refuses(g, wire, tmp_path):
    build(g)
    g.lightread(PAN, 22, "ssh")
    refused(g, tmp_path, "light reads not finished")


def test_a_device_whose_entry_allowed_fails_for_its_maker_refuses(g, wire, tmp_path):
    ready(g, FW)
    last = refused(g, tmp_path, "not allowed", ip=FW)
    assert T1 in last["reason"]


def test_entry_allowed_gets_the_guards_own_basis(g, wire, tmp_path, monkeypatch):
    ready(g, PAN)
    seen = []
    real = tiers.entry_allowed

    def spy(entry, tier, maker, product_ids, *, earned):
        seen.append((entry.path, tier, maker, tuple(product_ids), earned))
        return real(entry, tier, maker, product_ids, earned=earned)
    monkeypatch.setattr(tiers, "entry_allowed", spy)
    g.tiernuclei(PAN, 443, [T1])
    assert seen and set(seen) == {(T1, INF, V["paloalto"], (), "network")}


def test_entry_allowed_false_refuses_the_whole_call(g, wire, tmp_path, monkeypatch):
    ready(g, PAN)
    monkeypatch.setattr(tiers, "entry_allowed", lambda e, *a, earned: e.path != T2)
    last = refused(g, tmp_path, "not allowed", paths=(T1, T2))
    assert T2 in last["reason"] and T1 not in last["reason"].split("not allowed")[0].replace(T2, "")


def test_a_never_port_refuses(g, wire, tmp_path, monkeypatch):
    ready(g, PAN)
    monkeypatch.setattr(tiers, "NEVER_PORTS", tiers.NEVER_PORTS | {443})
    refused(g, tmp_path, "never-port")


def test_a_port_with_no_http_read_refuses(g, wire, tmp_path):
    ready(g, PAN)
    g.baseline(PAN, 22)
    refused(g, tmp_path, "no clean http", port=22)


def test_an_unclean_http_read_refuses(g, wire, tmp_path):
    build(g)
    wire["answers"][(PAN, 443, "http")] = LightAnswer(kind="http", error="reset", answered=True, scheme="https")
    read_all(g, PAN)
    refused(g, tmp_path, "no clean http")


def test_https_only_after_a_clean_tls_read(g, wire, tmp_path):
    build(g)
    wire["answers"][(PAN, 443, "tls")] = LightAnswer(kind="tls", error="handshake", answered=True)
    wire["answers"][(PAN, 443, "http")] = ok("http", scheme="http")
    read_all(g, PAN)
    g.baseline(PAN, 443)
    g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g)[0]["argv"][2] == f"http://{PAN}:443"


def test_no_baseline_refuses(g, wire, tmp_path):
    build(g)
    read_all(g, PAN)
    refused(g, tmp_path, "no baseline")


def test_a_health_stopped_device_refuses(g, wire, tmp_path):
    ready(g, PAN)
    wire["check"][(PAN, 443)] = None
    g.health(PAN, 443)
    wire["check"].pop((PAN, 443))
    refused(g, tmp_path, "health-stopped")


# --- the paths (D.3, Q6) ------------------------------------------------------------------------------------------------
class S(str):
    pass


@pytest.mark.parametrize("paths", [[], [T1] * 2, [T1, T2] + [f"x{i}" for i in range(9)], None, T1, (b"x",), [1],
                                   [S(T1)], {T1}, [T1, None]])
def test_paths_not_one_to_ten_distinct_strings_refuse(g, wire, tmp_path, paths):
    ready(g, PAN)
    refused(g, tmp_path, "1 to 10|repeated|exactly", paths=paths)
    assert wire["probes"] == []                       # the shape is refused before the run list is even made


@pytest.mark.parametrize("bad", ["./" + T1, "http/cves/2024/../2024/CVE-2024-0012.yaml", "http//cves/2024/CVE-2024-0012.yaml",
                                 T1 + " ", "/" + T1, "HTTP/cves/2024/CVE-2024-0012.yaml", "http/cves/2024",
                                 "http/cves/2024/CVE-2024-0012.yml"])
def test_a_path_not_exactly_on_the_run_list_refuses_the_whole_call(g, wire, tmp_path, bad):
    ready(g, PAN)
    last = refused(g, tmp_path, "not on this run's tier list", paths=(T2, bad))
    assert repr(bad) in last["reason"]


def test_an_absolute_copy_path_is_not_a_list_path(g, wire, tmp_path):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])                      # the list is made
    wire["t"] += 1
    refused(g, tmp_path, "not on this run's tier list", paths=(str(dest(g) / T2),))


def test_a_tampered_copy_refuses(g, wire, tmp_path):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    copy = dest(g) / T2
    copy.write_bytes(copy.read_bytes() + b"\n# changed\n")
    wire["t"] += 1
    last = refused(g, tmp_path, "run copy", paths=(T2,))
    assert repr(T2) in last["reason"]


def test_a_symlinked_copy_refuses(g, wire, tmp_path):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    copy = dest(g) / T2
    keep = tmp_path / "elsewhere.yaml"
    keep.write_bytes(copy.read_bytes())
    copy.unlink()
    copy.symlink_to(keep)
    wire["t"] += 1
    refused(g, tmp_path, "run copy", paths=(T2,))


# --- the run list and the -omit-raw probe (once per run) -----------------------------------------------------------------
def test_the_run_list_is_made_once_in_a_private_folder(g, wire):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    wire["t"] += 1
    g.tiernuclei(PAN, 443, [T2])
    assert len(wire["probes"]) == 1
    assert wire["probes"][0][1] == ["-h", "-duc"] and wire["probes"][0][0] == "/fake/nuclei"
    assert oct(dest(g).stat().st_mode & 0o777) == "0o700"
    assert sorted(p.relative_to(dest(g)).as_posix() for p in dest(g).rglob("*.yaml")) == [T1, T2]
    assert g.tier_templates() == {"templates": 2}


def test_the_probe_line_prefix_is_pinned():
    assert guard_mod.OMIT_RAW_LINE == "-or, -omit-raw "
    assert guard_mod.TIER_PROBE_ARGS == ("-h", "-duc")


def test_the_help_probe_is_audited_before_it_starts_and_uses_the_pinned_env(g, wire, tmp_path, monkeypatch):
    """r1 MINOR-4: the guard's own order (audit, then start), and the probe reads the pinned config as every call."""
    inner = guard_mod.tools._probe
    seen = {}

    def probe(path, argv, run, limit, env=None):
        seen["lines"] = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
        seen["env"] = env
        return inner(path, argv, run, limit)
    monkeypatch.setattr(guard_mod.tools, "_probe", probe)
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    line = seen["lines"][-1]
    assert {k: line[k] for k in ("result", "tool", "step", "args")} == {
        "result": "ALLOWED", "tool": guard_mod.TIERNUCLEI, "step": "help-probe", "args": ["-h", "-duc"]}
    assert seen["env"] == g.env("nuclei")
    assert seen["env"]["XDG_CONFIG_HOME"] == str(g.ctx.run_dir.resolve() / guard_mod.PINNED_CONFIG_DIR)


def test_a_pinned_config_error_leaves_no_allowed_probe_line(g, wire, tmp_path, monkeypatch):
    """r2 N-a: env("nuclei") is read before the help-probe ALLOWED line, so its error leaves no ALLOWED without a start."""
    def boom(tool):
        raise OSError("no pinned config")
    monkeypatch.setattr(g, "env", boom)
    ready(g, PAN)
    refused(g, tmp_path, "tier templates: none")
    assert not [x for x in audit(tmp_path) if x.get("result") == "ALLOWED" and x.get("step") == "help-probe"]


def test_the_outside_fetch_list_is_made_before_the_health_check(g, wire, monkeypatch):
    """r1 N6: the cold outside-fetch walk sits in the run list, never between the door's check and its after-slot vet."""
    seen = []
    real_excl = g._exclusion_list
    g._exclusion_list = lambda: (seen.append("exclusion"), real_excl())[1]
    real_check = g._health_once

    def check(*a, **k):
        seen.append("health")
        return real_check(*a, **k)
    monkeypatch.setattr(g, "_health_once", check)
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    assert seen[:2] == ["exclusion", "health"]


@pytest.mark.parametrize("probe", [("Usage:\n   -irr, -include-rr -omit-raw   include ...\n", False), (None, True),
                                   (None, False), ("", False), (b"   -or, -omit-raw  x", False), OSError("boom"),
                                   ("x -or, -omit-raw  omit\n", False)])
def test_no_omit_raw_means_no_tier_nuclei_this_run(g, wire, tmp_path, probe):
    ready(g, PAN)
    wire["probe"] = probe
    refused(g, tmp_path, "tier templates: none")
    wire["probe"] = (HELP, False)
    wire["t"] += 1
    refused(g, tmp_path, "tier templates: none")      # recorded once: never retried in the run
    assert len(wire["probes"]) == 1
    assert "none" in g.tier_templates()["error"]
    assert not dest(g).exists()


def test_no_nuclei_installed_refuses(tmp_path, wire):
    g = make(tmp_path, nuclei=None)
    g._exclusion_list = lambda: EXCL
    ready(g, PAN)
    with pytest.raises(Refused, match="tier templates: none"):
        g.tiernuclei(PAN, 443, [T1])
    assert wire["probes"] == []


@pytest.mark.parametrize("what", ["list", "notes"])
def test_a_list_error_means_no_tier_nuclei_this_run(g, wire, tmp_path, monkeypatch, what):
    ready(g, PAN)
    monkeypatch.setattr(guard_mod, "TIER_LIST" if what == "list" else "TIER_NOTES", tmp_path / "missing.txt")
    refused(g, tmp_path, r"tier templates: none \(list error\)")
    assert g.tier_templates() == {"error": "tier templates: none (list error)"}


def test_the_shipped_list_paths_are_the_products():
    assert guard_mod.TIER_LIST.resolve() == (REPO / "config" / "tier-templates.txt").resolve()
    assert guard_mod.TIER_NOTES.resolve() == (REPO / "config" / "tier-templates-notes.txt").resolve()


def test_no_list_is_made_before_the_first_call(g, wire):
    ready(g, PAN)
    assert g.tier_templates() == {"error": "tier templates: not made yet"}
    assert wire["probes"] == []


# --- the health check under the same hold (v6 §3 N3) ---------------------------------------------------------------------
def test_a_failed_check_stops_the_device_and_starts_nothing(g, wire, tmp_path):
    ready(g, PAN)
    wire["check"][(PAN, 443)] = None
    with pytest.raises(Refused, match="health check"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == [] and PAN in g._health_stopped
    assert not g._deep_ports


def test_a_slow_check_stops_the_device(g, wire, tmp_path):
    ready(g, PAN)
    wire["check"][(PAN, 443)] = 5.0
    with pytest.raises(Refused, match="health check"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == [] and PAN in g._health_stopped


def test_the_device_is_held_during_the_call(g, wire):
    ready(g, PAN)
    seen = []

    def during():
        for door in (lambda: g.lightread(PAN, 636, "tls"), lambda: g.health(PAN, 443), lambda: g.baseline(PAN, 636),
                     lambda: g.tiernuclei(PAN, 443, [T2]), lambda: g.tier_template_basis(PAN)):
            try:
                door()
                seen.append("ran")
            except Refused as exc:
                seen.append(str(exc))
    g.during = during
    g.tiernuclei(PAN, 443, [T1])
    assert len(seen) == 5 and all("in flight" in s or "one try only" in s for s in seen), seen
    g.during = None
    assert not g._light_busy


# --- after the slot (pen add (1)): everything checked again --------------------------------------------------------------
def slot_hook(g, monkeypatch, act):
    real = g.budget.acquire

    def acquire(*a, **k):
        slot = real(*a, **k)
        if a and a[0] == "nuclei":
            act()
        return slot
    monkeypatch.setattr(g.budget, "acquire", acquire)


def test_a_check_older_than_30_s_after_the_slot_refuses(g, wire, monkeypatch):
    ready(g, PAN)
    slot_hook(g, monkeypatch, lambda: wire.__setitem__("t", wire["t"] + hj.CHECK_MAX_AGE_S + 0.01))
    with pytest.raises(Refused, match="check"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == [] and not g._deep_ports


def test_a_check_exactly_30_s_old_is_still_good(g, wire, monkeypatch):
    ready(g, PAN)
    slot_hook(g, monkeypatch, lambda: wire.__setitem__("t", wire["t"] + hj.CHECK_MAX_AGE_S))
    g.tiernuclei(PAN, 443, [T1])
    assert len(nuclei_runs(g)) == 1


def test_a_deep_step_ending_after_the_check_refuses(g, wire, monkeypatch):
    ready(g, PAN)
    ips = next(k for k in g._tier_plan if PAN in k)

    def later():
        wire["t"] += 1
        g._deep_end[ips] = wire["t"]
    slot_hook(g, monkeypatch, later)
    with pytest.raises(Refused, match="check"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == []


def test_a_cap_during_the_slot_wait_refuses(g, wire, monkeypatch):
    ready(g, PAN)
    slot_hook(g, monkeypatch, lambda: g.cap_tiers(TF))
    with pytest.raises(Refused, match="truly_fragile|basis"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == []


def test_a_stop_of_the_device_during_the_slot_wait_refuses(g, wire, monkeypatch):
    ready(g, PAN)

    def stop_it():
        with g._lock:
            dev = g._health_device(PAN, 443)
            g._health_stop_record(dev, PAN, 443, guard_mod.STOPPED_SILENT, 0.02, None, wire["t"])
    slot_hook(g, monkeypatch, stop_it)
    with pytest.raises(Refused, match="health-stopped"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == []


def test_a_run_wide_stop_during_the_slot_wait_refuses(g, wire, monkeypatch):
    ready(g, PAN)
    slot_hook(g, monkeypatch, lambda: g._final_keep(g._tier_plan[key(g, FW)], [(FW, 443)], {}, hj.LOST))
    with pytest.raises(Refused, match="run-wide stop"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == []


def test_a_final_check_beginning_during_the_slot_wait_refuses(g, wire, monkeypatch):
    """r2 N-e: the final-tried wall holds at the after-slot vet too (the hold makes it equivalent: pin both)."""
    ready(g, PAN)
    ips = key(g, PAN)

    def began():
        with g._lock:
            g._final_tried.add(ips)
    slot_hook(g, monkeypatch, began)
    with pytest.raises(Refused, match="final check has begun"):
        g.tiernuclei(PAN, 443, [T1])
    assert nuclei_runs(g) == []


def test_a_copy_changed_during_the_slot_wait_refuses(g, wire, monkeypatch):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T2])
    wire["t"] += 1
    copy = dest(g) / T1
    slot_hook(g, monkeypatch, lambda: copy.write_bytes(copy.read_bytes() + b"#"))
    with pytest.raises(Refused, match="run copy"):
        g.tiernuclei(PAN, 443, [T1])
    assert len(nuclei_runs(g)) == 1


def capture_tier(g, monkeypatch):
    got = {}
    real = g._call

    def spy(tool, args, log_name, timeout=None, **kw):
        got["tier"] = kw.get("tier")
        return real(tool, args, log_name, timeout, **kw)
    monkeypatch.setattr(g, "_call", spy)
    return got


def vetted_call(g, monkeypatch, *ips):
    """A real tier call of PAN, then its TierCall as the after-slot vet sees it: the device held, no deep step yet."""
    ready(g, PAN, *ips)
    got = capture_tier(g, monkeypatch)
    g.tiernuclei(PAN, 443, [T1])
    tc = got["tier"]
    with g._lock:
        g._deep_end.clear()
        g._deep_ports.clear()
        g._light_busy.update(tc.ips)
    g._tier_vet(tc)                                   # control: the call as built passes again
    return tc


@pytest.mark.parametrize("change", ["u-ip", "u-port", "u-scheme", "extra-t", "drop-flag", "add-H", "rl", "jle",
                                    "swap-t", "dup-flag"])
def test_the_final_shape_check_refuses_any_other_argv(g, wire, monkeypatch, change):
    """Pen add (1): the -u address is the very ip the basis was read for, and the argv is exactly the guard's own,
    checked again inside the vet that runs after the slot."""
    tc = vetted_call(g, monkeypatch, FW)
    argv = list(tc.argv)
    i = argv.index("-u") + 1
    if change == "u-ip":
        argv[i] = f"https://{FW}:443"
    elif change == "u-port":
        argv[i] = f"https://{PAN}:8443"
    elif change == "u-scheme":
        argv[i] = f"http://{PAN}:443"
    elif change == "extra-t":
        argv[i + 1:i + 1] = ["-t", str(dest(g) / T2)]
    elif change == "drop-flag":
        argv.remove("-omit-raw")
    elif change == "add-H":
        argv += ["-H", "Host: example.com"]
    elif change == "rl":
        argv[argv.index("-rl") + 1] = "50"
    elif change == "swap-t":
        argv[argv.index("-t") + 1] = str(dest(g) / T2)
    elif change == "dup-flag":
        argv += ["-dr"]
    else:
        argv[argv.index("-jle") + 1] = str(g.ctx.run_dir.resolve() / "elsewhere.jsonl")
    with pytest.raises(Refused):
        g._tier_vet(dataclasses.replace(tc, argv=tuple(argv)))


@pytest.mark.parametrize("field, value", [("ip", PAN2), ("port", 22), ("scheme", "http"), ("ips", (PAN2,)),
                                          ("check_at", 1.0)])
def test_the_tier_vet_refuses_a_call_whose_own_fields_changed(g, wire, monkeypatch, field, value):
    tc = vetted_call(g, monkeypatch, PAN2)
    with pytest.raises(Refused):
        g._tier_vet(dataclasses.replace(tc, **{field: value}))


def test_the_tier_vet_refuses_once_the_basis_changed(g, wire, monkeypatch):
    tc = vetted_call(g, monkeypatch)
    with pytest.raises(Refused):
        g._tier_vet(dataclasses.replace(tc, basis=(INF, V["fortinet"], (), "network")))


# --- the deep step and Stop (pen add (2)) -------------------------------------------------------------------------------
def test_no_deep_step_when_the_call_never_started(g, wire, monkeypatch):
    ready(g, PAN)
    slot_hook(g, monkeypatch, lambda: wire.__setitem__("t", wire["t"] + 31))
    with pytest.raises(Refused):
        g.tiernuclei(PAN, 443, [T1])
    assert not g._deep_ports and not g._deep_end


def test_a_nonzero_exit_still_ends_the_deep_step(g, wire):
    ready(g, PAN)

    def fail_run(tool, args, argv, log_name, timeout, left, on_start=None,
                 stdout=None, finish=None, env_extra=None):
        g.runs.append({"tool": tool, "argv": list(argv)})
        if on_start is not None:
            on_start()
        raise RuntimeError("tool crashed")
    g._run = fail_run
    with pytest.raises(RuntimeError):
        g.tiernuclei(PAN, 443, [T1])
    ips = next(k for k in g._tier_plan if PAN in k)
    assert g._deep_ports[ips] == {(PAN, 443)} and not g._light_busy


def test_stop_during_the_call_kills_the_group_and_still_ends_the_deep_step(tmp_path, wire):
    script = tmp_path / "nuclei"
    script.write_text("#!/bin/sh\nsleep 30 &\nwait\n")
    script.chmod(0o700)
    g = make(tmp_path, nuclei=str(script))
    g._exclusion_list = lambda: EXCL
    g._call_ping = None
    real_call = g._call

    def call(tool, args, log_name, timeout=None, **kw):
        if tool == "ping":
            return 0
        return real_call(tool, args, log_name, timeout, **kw)
    g._call = call
    ready(g, PAN)
    box = {}

    def go():
        try:
            g.tiernuclei(PAN, 443, [T1])
        except BaseException as exc:                  # noqa: BLE001 (the test reads what came back)
            box["exc"] = exc
    t = threading.Thread(target=go)
    t.start()
    pgids = g.ctx.run_dir / "tool-pgids"
    for _ in range(200):
        if pgids.exists() and pgids.read_text().strip():
            break
        time.sleep(0.02)
    pid = int(pgids.read_text().split()[-1])
    g.stop()
    t.join(10)
    assert not t.is_alive() and isinstance(box.get("exc"), Stopped)
    for _ in range(100):
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("the nuclei process group is still alive")
    ips = next(k for k in g._tier_plan if PAN in k)
    assert g._deep_ports[ips] == {(PAN, 443)} and ips in g._deep_end and not g._light_busy


# --- a device whose final check began takes no further deep step (r1 MUST-1) ----------------------------------------------
def test_no_tier_call_after_the_devices_final_check(g, wire, tmp_path):
    """MUST-1: a tier call after the device's final check would never get one (MF9, the run-wide stop)."""
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    wire["t"] += 20
    assert g.final_check(PAN).verdict == hj.ANSWERING
    wire["t"] += 5
    last = refused(g, tmp_path, "final check has begun", paths=(T2,))
    assert last["tool"] == guard_mod.TIERNUCLEI
    assert len(nuclei_runs(g)) == 1


def test_the_deep_step_starts_even_when_the_pgids_write_fails(tmp_path, wire, monkeypatch):
    """r1 MINOR-1 (probe P3) + r2 MUST-1: the process started before its pid could be written. The door's deep step
    still starts, and the error kills the process: it is the guard's until it ends, never a probe left running while
    the device is freed."""
    marker = tmp_path / "late"
    script = tmp_path / "nuclei"
    script.write_text(f"#!/bin/sh\nsleep 1\ntouch {marker}\n")     # r2 N2-2: 1 s, not 4: the kill is synchronous
    script.chmod(0o700)
    g = make(tmp_path, nuclei=str(script))
    g._exclusion_list = lambda: EXCL
    real_call = g._call
    owned = []
    real_kill = guard_mod._kill_group

    def kill(proc, *a, **k):                          # r2: at the kill the process is still recorded for Stop
        with g._lock:
            owned.append(proc in g._procs)
        return real_kill(proc, *a, **k)
    monkeypatch.setattr(guard_mod, "_kill_group", kill)

    def call(tool, args, log_name, timeout=None, **kw):
        if tool == "ping":
            return 0
        return real_call(tool, args, log_name, timeout, **kw)
    g._call = call
    ready(g, PAN)
    (g.ctx.run_dir / "tool-pgids").mkdir()            # the pgids append now fails AFTER Popen
    with pytest.raises(OSError):
        g.tiernuclei(PAN, 443, [T1])
    ips = next(k for k in g._tier_plan if PAN in k)
    assert owned == [True]                            # MUST-1: _procs.add happens before the write (X4 killed)
    assert g._procs == set()                          # nothing is left running or owned
    assert g._deep_ports.get(ips) == {(PAN, 443)} and ips in g._deep_end and not g._light_busy
    time.sleep(1.5)                                   # r2 N2-2: an unkilled fake touches it at 1 s, a killed one never
    assert not marker.exists()                        # MUST-1: the call's error never leaves nuclei running


# --- the raced stop and a raising on_start (r2 N2-1, N2-3; NEXT 481) -------------------------------------------------------
def test_a_stop_that_races_the_start_still_kills_the_call(tmp_path, wire, monkeypatch):
    """r2 N2-1 (Y4): a Stop landing between Popen and `_procs.add` finds a process the guard has not recorded yet,
    so only the `raced` kill can stop it. Stopped comes back, nothing is left owned, and the fake's later command
    never runs."""
    marker = tmp_path / "late"
    script = tmp_path / "nuclei"
    script.write_text(f"#!/bin/sh\nsleep 1\ntouch {marker}\n")
    script.chmod(0o700)
    g = make(tmp_path, nuclei=str(script))
    g._exclusion_list = lambda: EXCL
    real_call = g._call

    def call(tool, args, log_name, timeout=None, **kw):
        if tool == "ping":
            return 0
        return real_call(tool, args, log_name, timeout, **kw)
    g._call = call
    ready(g, PAN)
    real_popen = guard_mod.subprocess.Popen

    def popen(argv, *a, **kw):
        proc = real_popen(argv, *a, **kw)
        if str(argv[0]) == str(script):
            g.stop()                                  # the window between Popen and `_procs.add`
        return proc
    monkeypatch.setattr(guard_mod.subprocess, "Popen", popen)
    with pytest.raises(Stopped):
        g.tiernuclei(PAN, 443, [T1])
    assert g._procs == set()                          # nothing is left running or owned
    time.sleep(1.5)
    assert not marker.exists()                        # N2-1: the raced process was killed


def test_a_raising_on_start_still_ends_in_the_kill(tmp_path):
    """r2 N2-3: `on_start()` is the first line inside the wait's try, so a hook that raises still ends in the
    BaseException kill: the process is killed and `_procs` ends empty. (The tier door's `started.set` cannot raise
    today; this pins the belt.)"""
    marker = tmp_path / "late"
    script = tmp_path / "nuclei"
    script.write_text(f"#!/bin/sh\nsleep 1\ntouch {marker}\n")
    script.chmod(0o700)
    g = make(tmp_path, nuclei=str(script))

    def boom():
        raise RuntimeError("on_start failed")

    with pytest.raises(RuntimeError, match="on_start failed"):
        g._run("nuclei", [], [str(script)], "nuclei-n23.log", None, None, on_start=boom)
    assert g._procs == set()                          # N2-3: nothing is left owned
    time.sleep(1.5)
    assert not marker.exists()                        # N2-3: and the process was killed


# --- the run-wide stop (v6 §3 Ruling 2; v6.1 B4, B5) --------------------------------------------------------------------
def key(g, ip):
    return next(k for k in g._tier_plan if ip in k)


def halt(g, wire, how):
    """Set one run-wide stop that covers PAN, by each of its triggers (none of them a stop of PAN itself)."""
    if how in ("silent", "internal-error"):
        g._final_keep(g._tier_plan[key(g, FW)], [(FW, 443)], {}, hj.LOST, cut=how == "internal-error")
    elif how == "three-stopped":
        for ip in (FW, ZYX, DRAY):
            read_all(g, ip)
            wire["check"][(ip, 443)] = None
            g.baseline(ip, 443)
            wire["t"] += 1
    elif how == "same-maker":
        read_all(g, PAN2)
        wire["check"][(PAN2, 443)] = None
        g.baseline(PAN2, 443)
    elif how == "same-pattern":
        k = key(g, PAN)
        g._tier_plan[k] = dataclasses.replace(g._tier_plan[k], product_ids=("net-pfsense",))
        g._stopped_devices[key(g, FW)] = {"maker": "Another Maker", "patterns": ("net-pfsense",)}
    with g._lock:
        why = g._tier_halt(g._tier_plan[key(g, PAN)])
    assert why is not None and why.startswith("run-wide stop") and PAN not in g._health_stopped
    return why


HALTS = ["silent", "internal-error", "three-stopped", "same-maker", "same-pattern"]


def health_lines(tmp_path, ip, result):
    return [x for x in audit(tmp_path) if x.get("tool") == guard_mod.HEALTH and x.get("result") == result
            and ip in (x.get("args") or [])[:1]]


@pytest.mark.parametrize("how", HALTS)
def test_after_a_run_wide_stop_no_new_baseline_starts_on_a_device_it_covers(g, wire, tmp_path, how):
    """Lane r1 safety final MINOR-2 (lane decision, fail closed, pending the owner's S1 ruling): after any run-wide stop
    the guard starts no NEW baseline on a device the stop covers, every trigger: one device silent entirely, a final
    check cut by an error, three health-stopped devices, the same maker, the same product pattern. Refused and audited,
    and not one check sample went out."""
    build(g)
    read_all(g, PAN)
    why = halt(g, wire, how)
    before = len(health_lines(tmp_path, PAN, "ALLOWED"))
    with pytest.raises(Refused, match="run-wide stop") as caught:
        g.baseline(PAN, 443)
    assert str(caught.value) == why
    assert len(health_lines(tmp_path, PAN, "ALLOWED")) == before == 0
    assert health_lines(tmp_path, PAN, "REFUSED")[-1]["reason"] == why
    assert (PAN, 443) not in g._baseline


@pytest.mark.parametrize("how", HALTS)
def test_after_a_run_wide_stop_no_new_health_check_starts_on_a_device_it_covers(g, wire, tmp_path, how):
    ready(g, PAN)                                       # baselined before the stop
    why = halt(g, wire, how)
    before = len(health_lines(tmp_path, PAN, "ALLOWED"))
    with pytest.raises(Refused, match="run-wide stop") as caught:
        g.health(PAN, 443)
    assert str(caught.value) == why and len(health_lines(tmp_path, PAN, "ALLOWED")) == before
    assert health_lines(tmp_path, PAN, "REFUSED")[-1]["reason"] == why


@pytest.mark.parametrize("how", HALTS)
def test_after_a_run_wide_stop_an_owed_final_check_still_runs(g, wire, tmp_path, how):
    """The lane decision keeps the device's own safety: a device that already had a deep step (its tier call) gets its
    final check after any run-wide stop."""
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    halt(g, wire, how)
    record = g.final_check(PAN)
    assert record.verdict == hj.ANSWERING and key(g, PAN) in g._final


@pytest.mark.parametrize("how", HALTS)
def test_after_a_run_wide_stop_no_new_light_read_starts_on_a_device_it_covers(g, wire, tmp_path, how):
    """The same lane decision for the light reads (the stage reads every device before any deep step, so this is the
    guard's own wall for any other caller): refused and audited, the wire not reached."""
    build(g)
    why = halt(g, wire, how)
    first = sorted(k for k in g._light_plan if k[0] == PAN)[0]
    reads = len(wire["reads"]) if "reads" in wire else None
    with pytest.raises(Refused, match="run-wide stop") as caught:
        g.lightread(*first)
    assert str(caught.value) == why and first not in g._light_reads
    assert reads is None or len(wire["reads"]) == reads
    last = [x for x in audit(tmp_path) if x.get("tool") == guard_mod.LIGHTREAD][-1]
    assert last["result"] == "REFUSED" and last["reason"] == why


def test_a_family_stop_leaves_a_device_of_another_maker_its_baseline(g, wire, tmp_path):
    """The check is the run-wide stop for THIS device: a same-maker stop of the Palo Alto boxes does not cover a
    Fortinet one, which still gets its baseline (fewer than three devices stopped)."""
    build(g)
    halt(g, wire, "same-maker")
    read_all(g, FW)
    assert g.baseline(FW, 443) is not None and health_lines(tmp_path, FW, "ALLOWED")


@pytest.mark.parametrize("verdict", [hj.ENTIRELY, hj.NOT_CHECKED_ERROR])
def test_one_silent_or_internal_error_final_stops_every_tier_call(g, wire, tmp_path, verdict):
    ready(g, PAN)
    g._final_keep(g._tier_plan[key(g, FW)], [(FW, 443)], {}, hj.LOST, cut=verdict == hj.NOT_CHECKED_ERROR)
    assert g._final[key(g, FW)].verdict == verdict
    refused(g, tmp_path, "run-wide stop")


def test_an_answering_final_does_not_stop_the_run(g, wire):
    ready(g, PAN)
    g._final_keep(g._tier_plan[key(g, FW)], [(FW, 443)], {(FW, 443): hj.PASS}, hj.ANSWERED)
    g.tiernuclei(PAN, 443, [T1])
    assert len(nuclei_runs(g)) == 1


def test_three_stopped_devices_stop_every_tier_call_baseline_stops_included(g, wire, tmp_path):
    """B5: a failed baseline counts toward the three."""
    build(g)
    for ip in (FW, ZYX):
        read_all(g, ip)
        wire["check"][(ip, 443)] = None
        g.baseline(ip, 443)                            # stopped answering at baseline
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])                       # two stopped devices: still allowed
    read_all(g, DRAY)
    wire["check"][(DRAY, 443)] = None
    g.baseline(DRAY, 443)
    wire["t"] += 1
    refused(g, tmp_path, "run-wide stop")


def test_a_baseline_stop_does_not_count_as_silent_entirely(g, wire):
    build(g)
    read_all(g, FW)
    wire["check"][(FW, 443)] = None
    g.baseline(FW, 443)
    assert g._final == {}
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    assert len(nuclei_runs(g)) == 1


def test_a_stopped_device_of_the_same_maker_stops_the_call(g, wire, tmp_path):
    ready(g, PAN)                                      # baselined before the stop: a new baseline would be refused
    read_all(g, PAN2)
    wire["check"][(PAN2, 443)] = None
    g.baseline(PAN2, 443)
    last = refused(g, tmp_path, "same maker")
    assert V["paloalto"] in last["reason"]


def test_a_stopped_device_with_the_same_pattern_stops_the_call(g, wire):
    """The same product-pattern id (N2), read by the run-wide check itself (no PAN pattern row exists to build one)."""
    ready(g, PAN)
    g._stopped_devices[key(g, FW)] = {"maker": "Another Maker", "patterns": ("net-pfsense",)}
    with g._lock:
        cur = g._tier_plan[key(g, PAN)]
        assert "same pattern" in g._tier_halt(dataclasses.replace(cur, product_ids=("net-pfsense",)))
        assert g._tier_halt(dataclasses.replace(cur, product_ids=("net-cisco-ios-server",))) is None
        assert g._tier_halt(cur) is None


def test_a_stop_records_the_devices_maker_and_patterns(g, wire):
    build(g)
    read_all(g, PAN2)
    wire["check"][(PAN2, 443)] = None
    g.baseline(PAN2, 443)
    assert g._stopped_devices[key(g, PAN2)] == {"maker": V["paloalto"], "patterns": ()}


# --- B4: a final check cut by an internal error -------------------------------------------------------------------------
def test_a_final_check_cut_by_an_internal_error_says_so(g, wire, monkeypatch):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    wire["t"] += 20
    real = g._health_result

    def boom(*a, **k):
        if a[3] == "final":
            raise OSError("disk full")
        return real(*a, **k)
    monkeypatch.setattr(g, "_health_result", boom)
    with pytest.raises(OSError):
        g.final_check(PAN)
    rec = g._final[key(g, PAN)]
    assert rec.verdict == hj.NOT_CHECKED_ERROR == "not checked: internal error"
    assert "stopped answering" not in rec.verdict


# --- B6: slow baseline ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("port, seconds, slow", [(443, 3.34, True), (443, 3.33, False), (22, 3.34, True),
                                                 (22, 3.3, False), (636, 1.67, True), (636, 1.66, False)])
def test_a_slow_baseline_gets_no_deep_step(g, wire, tmp_path, port, seconds, slow):
    build(g)
    read_all(g, PAN)
    wire["check"][(PAN, port)] = seconds
    got = g.baseline(PAN, port)
    line = [x for x in audit(tmp_path) if x.get("result") == "BASELINE"][-1]
    if slow:
        assert got is None and (PAN, port) not in g._baseline
        assert g._baseline_skip[(PAN, port)] == guard_mod.SKIPPED_SLOW_BASELINE == "skipped: slow baseline"
        assert line["reason"] == "skipped: slow baseline" and line["baseline"] == seconds
        with pytest.raises(Refused, match="slow baseline"):
            g.health(PAN, port)
        assert PAN not in g._health_stopped           # slow is no stop: the port only gets no deep step
    else:
        assert got is not None and g._baseline[(PAN, port)].seconds == seconds


def test_the_slow_baseline_door_refusal(g, wire, tmp_path):
    build(g)
    read_all(g, PAN)
    wire["check"][(PAN, 443)] = 4.0
    g.baseline(PAN, 443)
    refused(g, tmp_path, "slow baseline")


def test_the_cut_off_is_derived_from_the_wire_walls(g, wire, monkeypatch):
    monkeypatch.setattr(lightwire, "WALL_S", 30.0)
    build(g)
    read_all(g, PAN)
    wire["check"][(PAN, 443)] = 5.0
    assert g.baseline(PAN, 443) is not None          # 30 / 3 = 10 s: 5 s is no slow baseline


def test_a_cut_off_that_cannot_be_read_is_slow(g, wire, monkeypatch):
    monkeypatch.setattr(hj, "slow_cutoff", lambda wall_s: None)
    build(g)
    read_all(g, PAN)
    assert g.baseline(PAN, 443) is None and g._baseline_skip[(PAN, 443)] == "skipped: slow baseline"


# --- the outside-fetch list reaches the tier copies too (r1 MINOR-3) ------------------------------------------------------
def test_a_template_on_the_outside_fetch_list_refuses_the_whole_call(g, wire, tmp_path):
    ready(g, PAN)
    g._exclusion_stats = guard_mod.outside_fetch.ListStats(entries=1, walked=1, unreadable=0, paths=frozenset({T1}))
    last = refused(g, tmp_path, "exclusion list", paths=(T1, T2))
    assert T1 in last["reason"] and T2 not in last["reason"]


def test_a_list_never_made_refuses_before_the_health_check(g, wire, tmp_path, monkeypatch):
    """r2 N-d: once the first build's outside-fetch list raised, later calls refuse at the pick, never on an empty set."""
    ready(g, PAN)
    g._exclusion_stats = None
    seen = []
    real_check = g._health_once

    def check(*a, **k):
        seen.append("health")
        return real_check(*a, **k)
    monkeypatch.setattr(g, "_health_once", check)
    refused(g, tmp_path, "outside-fetch list is not made")
    assert seen == []


def test_the_after_slot_vet_refuses_a_template_on_the_outside_fetch_list(g, wire, monkeypatch):
    tc = vetted_call(g, monkeypatch)
    g._exclusion_stats = guard_mod.outside_fetch.ListStats(entries=1, walked=1, unreadable=0, paths=frozenset({T1}))
    with pytest.raises(Refused, match="exclusion list"):
        g._tier_vet(tc)


# --- pins: one door, #10 unchanged (pen Q3; r1 N4: every file, aliases too) -----------------------------------------------
@functools.cache
def _guard_source():
    """guard.py's text and its function nodes by name, parsed on first use and then once per process.

    This used to run at module import, so every xdist worker paid it (and `_tier_pins()` below) during
    collection, before a test ran (NEXT 603). Only the pin tests read the tree; they get the same text
    and the same nodes as before."""
    text = (REPO / "scanengine" / "guard.py").read_text()
    tree = ast.parse(text)
    return text, {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


TIER_METHODS = ("_call", "_vet_again")            # the only methods that take the door's `tier=` hand-off


def _functions(tree):
    return [(n.name, n) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _aliases(tree):
    """Names bound straight from a method that takes `tier=` (`c = self._call`): a call by that name is a hand-off."""
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Attribute) and n.value.attr in TIER_METHODS:
            names.update(t.id for t in n.targets if isinstance(t, ast.Name))
    return names


def _calls_with_tier(fn, aliases=frozenset()):
    """Calls handing a `tier=` on, by the method itself or through an alias (LightDevice(tier=...) is no hand-off)."""
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call) and any(k.arg == "tier" for k in n.keywords)
            and ((isinstance(n.func, ast.Attribute) and n.func.attr in TIER_METHODS)
                 or (isinstance(n.func, ast.Name) and n.func.id in aliases))]


def _mentions(tree, name):
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id == name:
            return True
        if isinstance(n, ast.Attribute) and n.attr == name:
            return True
        if isinstance(n, (ast.Import, ast.ImportFrom)) and any(a.name == name or a.asname == name for a in n.names):
            return True
    return False


def _tier_pins():
    """r1 N4, one pass over every .py under scanengine/ (stages included) and app/: each file's tree is dropped as soon
    as it is walked. Never keep the package's ASTs alive: a suite worker's RSS is pinned by another test
    (test_vulnkb_nvd's 64 MiB VmHWM bound), and four workers' copies of them took the suite scope past its 2 GB."""
    handoffs, vet_callers, named, builders = set(), set(), set(), set()
    files = sorted((REPO / "scanengine").rglob("*.py")) + sorted((REPO / "app").rglob("*.py"))
    for p in files:
        tree = ast.parse(p.read_text())
        aliases = _aliases(tree)
        for name, fn in _functions(tree):
            if _calls_with_tier(fn, aliases):
                handoffs.add((p.name, name))
            if any(isinstance(n, ast.Attribute) and n.attr == "_tier_vet" for n in ast.walk(fn)):
                vet_callers.add((p.name, name))
            if any(isinstance(n, ast.Call) and (
                    (isinstance(n.func, ast.Name) and n.func.id == "TierCall")
                    or (isinstance(n.func, ast.Attribute) and n.func.attr == "TierCall")) for n in ast.walk(fn)):
                builders.add((p.name, name))
        if p.name != "guard.py":
            named.update((p.name, name) for name in ("TierCall", "_tier_vet", "_tier_gate")
                         if _mentions(tree, name))
    return frozenset(handoffs), frozenset(vet_callers), frozenset(named), frozenset(builders)


@functools.cache
def _pins():
    """`_tier_pins()` once per process, on first use: (hand_offs, vet_callers, named_outside,
    tier_call_builders). It walks every .py under scanengine/ and app/, so it used to make every xdist
    worker pay that walk at collection (NEXT 603); the pin tests now pay it, once, when they run."""
    return _tier_pins()


def test_only_the_door_hands_a_tier_call_to_the_private_path():
    hand_offs = _pins()[0]
    fns = _guard_source()[1]
    assert sorted(hand_offs) == [("guard.py", "_call"), ("guard.py", "tiernuclei")]   # the door and _call's own re-vet
    (door_call,) = _calls_with_tier(fns["tiernuclei"])
    assert isinstance(door_call.func, ast.Attribute) and door_call.func.attr == "_call"
    assert isinstance(door_call.args[0], ast.Constant) and door_call.args[0].value == "nuclei"
    (inner,) = _calls_with_tier(fns["_call"])
    assert isinstance(inner.func, ast.Attribute) and inner.func.attr == "_vet_again"


def test_vet_and_call_never_reach_the_tier_path():
    fns = _guard_source()[1]
    for name in ("vet", "call", "_vet_args"):
        assert not _calls_with_tier(fns[name]), name
        assert not any(isinstance(n, ast.Attribute) and n.attr in ("_tier_vet", "tiernuclei") for n in ast.walk(fns[name]))
    # `env_extra` (NEXT 623a t3) is the stage's route for a secret's environment, never a tier one:
    # the door's own `wall_s`/`tier` stay on `_call` alone.
    assert fns["call"].args.kwonlyargs and [a.arg for a in fns["call"].args.kwonlyargs] == [
        "exclusive", "env_extra"]


def test_only_the_tier_path_calls_the_tier_vet():
    vet_callers = _pins()[1]
    assert sorted(vet_callers) == [("guard.py", "_call"), ("guard.py", "_vet_again")]


def test_no_other_file_names_the_tier_door_or_its_type():
    """r1 N4: neither scanengine/ (stages included) nor app/ names the door's private parts."""
    named_outside = _pins()[2]
    assert sorted(named_outside) == []


def test_only_the_door_builds_the_tier_call_type():
    tier_call_builders = _pins()[3]
    assert sorted(tier_call_builders) == [("guard.py", "tiernuclei")]


def test_ssh_audit_is_still_no_tier_step():
    guard = _guard_source()[0]
    assert "ssh-audit" not in guard and "ssh-audit" not in (REPO / "scanengine" / "tiers.py").read_text()


def test_call_with_a_tier_argv_is_still_refused_by_10(g, wire):
    """The door's argv through the stage's own `call` is a deep nuclei call on a fragile address: refused."""
    ready(g, PAN)
    with pytest.raises(Refused, match="fragile|template path"):
        g.call("nuclei", ["-u", f"https://{PAN}:443", "-t", T1], "x.log")


# --- NEXT 460: the address index -----------------------------------------------------------------------------------------
def test_the_index_names_every_address_once(g, wire):
    build(g)
    assert g._tier_index == {ip: ips for ips in g._tier_plan for ip in ips}


_LOOKUPS = ("tier_of", "tier_template_basis", "_tier_basis", "_tier_gate", "tiernuclei", "_tier_vet", "_health_device",
            "_tier_halt")


@pytest.mark.parametrize("name", _LOOKUPS)
def test_no_lookup_walks_a_plan(name):
    """460 (r1 NIT-6): every address lookup goes through `_tier_index`; none iterates the tier or light plan (r1
    MINOR-2: `_tier_halt` reads its O(1) flag, never `_final`)."""
    fn = _guard_source()[1][name]
    walked = ("_tier_plan", "_light_plan", "_final") if name == "_tier_halt" else ("_tier_plan", "_light_plan")
    for n in ast.walk(fn):
        if isinstance(n, ast.Attribute) and n.attr in ("items", "keys", "values", "copy"):
            assert not (isinstance(n.value, ast.Attribute) and n.value.attr in walked), name
        if isinstance(n, (ast.For, ast.comprehension)):
            assert not (isinstance(n.iter, ast.Attribute) and n.iter.attr in walked), name
        if isinstance(n, ast.Call) and n.args:
            assert not any(isinstance(a, ast.Attribute) and a.attr in walked for a in n.args), name


def test_final_check_finds_its_device_through_the_index(g, wire):
    ready(g, PAN)
    g.tiernuclei(PAN, 443, [T1])
    wire["t"] += 20
    rec = g.final_check(PAN)
    assert rec.verdict == hj.ANSWERING


def test_an_address_the_index_does_not_name_is_unplanned(g, wire):
    ready(g, PAN)
    with g._lock:
        del g._tier_index[PAN]
    assert g.tier_of(PAN) == LA
    with pytest.raises(Refused):
        g.tier_template_basis(PAN)


def test_the_index_build_refuses_two_devices_that_share_an_address(g, wire, tmp_path, monkeypatch):
    """r1 N7: the 460 index maps each address once; two devices on one address is refused (fail closed).
    r2 N-b: the refusal comes before the PLANNED line, so the log never shows a plan that never took force."""
    def devices(*a, **k):
        return [((PAN, PAN2), None, {}), ((PAN2,), None, {})]
    monkeypatch.setattr(guard_mod.autofragile, "judged_device_records", devices)
    monkeypatch.setattr(g, "_tier_device", lambda ips, *a: guard_mod.TierDevice(
        ips, tiers.LEAVE_ALONE, "left alone: test", None, 1, None, None, ()))
    with pytest.raises(Refused, match="share an address"):
        build(g)
    assert g._tier_plan is None and g._tier_index == {}
    lines = [x for x in audit(tmp_path) if x.get("tool") == guard_mod.TIERPLAN]
    assert lines[-1]["result"] == "REFUSED" and not any(x.get("result") == "PLANNED" for x in lines)


# --- mutant pins (r0, briefs/next343-t7b-mutants-r0.txt): each wall alone, the guard's state poked so no later wall
# --- backs it up -----------------------------------------------------------------------------------------------------
def test_the_hand_off_alone_refuses(g, wire, tmp_path):
    """M02: the hand-off held with the plan not withdrawn (only `_handoff`)."""
    ready(g, PAN)
    with g._lock:
        g._handoff = True
    refused(g, tmp_path, "hand-off")


def test_a_withdrawn_plan_alone_refuses_with_its_own_words(g, wire, tmp_path):
    """M03: the gate's own withdrawn wall, before the basis says it with "no tier template"."""
    ready(g, PAN)
    with g._lock:
        g._tier_withdrawn = True
    assert refused(g, tmp_path, "withdrawn")["reason"] == guard_mod.TIER_WITHDRAWN


def test_the_gate_checks_the_address_then_every_device_address(g, wire, tmp_path, monkeypatch):
    """M04, M06: `_light_scope` on ip first, then on every address of its device (the fixtures' devices have one)."""
    ready(g, PAN)
    seen = []
    real = g._light_scope
    monkeypatch.setattr(g, "_light_scope", lambda x: (seen.append(x), real(x))[1])
    with g._lock:
        g._tier_gate(PAN, 443)
    assert seen == [PAN, *key(g, PAN)]


def test_a_denied_device_address_refuses(g, wire, tmp_path, monkeypatch):
    """M06: ip passes, then a device address (here the loop's) does not."""
    ready(g, PAN)
    calls = []

    def scope(x):
        calls.append(x)
        if len(calls) > 1:
            raise Refused(f"{x}: not allowed by scope (allow minus deny)")
    monkeypatch.setattr(g, "_light_scope", scope)
    refused(g, tmp_path, "not allowed by scope")


@pytest.mark.parametrize("change, words", [({"tier": LA}, "its device is leave_alone"),
                                           ({"held": "camera"}, "embedded checks not switched on yet")])
def test_the_gates_own_tier_walls_come_before_the_basis(g, wire, tmp_path, change, words):
    """M07, M08: with its light reads not finished, the gate names the tier or the hold, not "not finished"."""
    build(g)
    g.lightread(PAN, 22, "ssh")
    with g._lock:
        g._tier_plan[key(g, PAN)] = dataclasses.replace(g._tier_plan[key(g, PAN)], **change)
    refused(g, tmp_path, words)


def test_a_first_read_with_no_answer_refuses(g, wire, tmp_path):
    """M09."""
    ready(g, PAN)
    with g._lock:
        g._light_first[PAN] = False
    refused(g, tmp_path, "no answer at all")


@pytest.mark.parametrize("change", [{"https": False}, {"kind": "tls"}])
def test_a_baseline_of_another_kind_or_scheme_refuses(g, wire, tmp_path, change):
    """M16."""
    ready(g, PAN)
    with g._lock:
        g._baseline[(PAN, 443)] = dataclasses.replace(g._baseline[(PAN, 443)], **change)
    refused(g, tmp_path, "baseline record")


def test_a_check_that_did_not_pass_refuses_at_the_door(g, wire, tmp_path, monkeypatch):
    """M23: the door's own wall on the verdict (the after-slot vet would also refuse, with other words)."""
    ready(g, PAN)
    monkeypatch.setattr(g, "_health_once", lambda *a: (hj.SLOW, wire["t"]))
    last = refused(g, tmp_path, "did not pass")
    assert "slow" in last["reason"] or hj.SLOW in last["reason"]


def test_the_tier_vet_refuses_once_the_device_is_no_longer_held(g, wire, monkeypatch):
    """M26."""
    tc = vetted_call(g, monkeypatch)
    with g._lock:
        g._light_busy.clear()
    with pytest.raises(Refused, match="holds"):
        g._tier_vet(tc)


def test_the_tier_vet_refuses_other_ips_even_when_they_are_held(g, wire, monkeypatch):
    """M27."""
    tc = vetted_call(g, monkeypatch, PAN2)
    with g._lock:
        g._light_busy.update(key(g, PAN2))
    with pytest.raises(Refused, match="holds"):
        g._tier_vet(dataclasses.replace(tc, ips=key(g, PAN2)))


def test_the_tier_vet_refuses_a_scheme_change_with_a_matching_argv(g, wire, monkeypatch):
    """M29: the argv rebuilt for the other scheme, so only the scheme wall can refuse it."""
    tc = vetted_call(g, monkeypatch)
    argv = list(tc.argv)
    argv[argv.index("-u") + 1] = f"http://{PAN}:443"
    with pytest.raises(Refused, match="scheme"):
        g._tier_vet(dataclasses.replace(tc, scheme="http", argv=tuple(argv)))


def test_a_check_made_at_the_instant_the_last_deep_step_ended_refuses(g, wire, monkeypatch):
    """M32: "after the last deep step" is strictly after."""
    tc = vetted_call(g, monkeypatch)
    with g._lock:
        g._deep_end[tc.ips] = tc.check_at
    with pytest.raises(Refused, match="check"):
        g._tier_vet(tc)


def test_the_tier_vet_refuses_a_last_check_that_did_not_pass(g, wire, monkeypatch):
    """M34."""
    tc = vetted_call(g, monkeypatch)
    with g._lock:
        g._health_last[(PAN, 443)] = (tc.check_at, hj.SLOW, 0.02)
    with pytest.raises(Refused, match="check"):
        g._tier_vet(tc)


def test_the_tier_vet_refuses_a_check_that_is_not_the_guards_last(g, wire, monkeypatch):
    """M35: a check time inside the 30 s, but not the one the guard kept."""
    tc = vetted_call(g, monkeypatch)
    with pytest.raises(Refused, match="check"):
        g._tier_vet(dataclasses.replace(tc, check_at=tc.check_at - 1))


def test_the_tier_vet_asks_entry_allowed_again(g, wire, monkeypatch):
    """M37."""
    tc = vetted_call(g, monkeypatch)
    monkeypatch.setattr(tiers, "entry_allowed", lambda *a, **k: False)
    with pytest.raises(Refused, match="not allowed"):
        g._tier_vet(tc)


def test_the_tier_vet_refuses_another_results_file_with_a_matching_argv(g, wire, monkeypatch):
    """M38."""
    tc = vetted_call(g, monkeypatch)
    out = g.ctx.run_dir.resolve() / "elsewhere.jsonl"
    argv = list(tc.argv)
    argv[argv.index("-jle") + 1] = str(out)
    with pytest.raises(Refused, match="results file"):
        g._tier_vet(dataclasses.replace(tc, out=out, argv=tuple(argv)))


def test_the_tier_vet_refuses_an_entry_that_is_not_this_runs(g, wire, monkeypatch):
    """M39: same path and sha (the copy hashes, the argv matches), but no entry of the run's list."""
    tc = vetted_call(g, monkeypatch)
    other = (dataclasses.replace(tc.entries[0], template_id="something-else"),)
    with pytest.raises(Refused, match="not this run's list"):
        g._tier_vet(dataclasses.replace(tc, entries=other))


def test_a_baseline_exactly_at_the_cut_off_is_slow(g, wire, monkeypatch):
    """M46: "reaches its kind's cut-off" (v6.1 B6): 30 / 3 = 10.0 exactly."""
    monkeypatch.setattr(lightwire, "WALL_S", 30.0)
    build(g)
    read_all(g, PAN)
    wire["check"][(PAN, 443)] = 10.0
    assert g.baseline(PAN, 443) is None and g._baseline_skip[(PAN, 443)] == guard_mod.SKIPPED_SLOW_BASELINE


def test_an_index_read_the_light_plan_lacks_cannot_be_read(g, wire):
    """M51 (460)."""
    build(g)
    with g._lock:
        g._tier_reads[key(g, PAN)] = (*g._tier_reads[key(g, PAN)], (PAN, 9999, "ssh"))
        with pytest.raises(Refused, match="cannot be read"):
            g._health_device(PAN, None)


def test_an_index_naming_another_device_tuple_cannot_be_read(g, wire):
    """M52 (460): the index and the light plan must name one device."""
    build(g)
    ips = key(g, PAN)
    other = (*ips, "192.0.2.99")
    with g._lock:
        g._tier_reads[other] = g._tier_reads[ips]
        g._tier_index[PAN] = other
        with pytest.raises(Refused, match="cannot be read"):
            g._health_device(PAN, None)


def test_the_door_refuses_when_the_index_names_another_device(g, wire, tmp_path):
    """M55: an index pointing PAN at PAN2's device (same maker, ready) must not run PAN on PAN2's basis."""
    ready(g, PAN, PAN2)
    with g._lock:
        g._tier_index[PAN] = key(g, PAN2)
    refused(g, tmp_path, "cannot be read")


def test_a_tier_folder_already_there_is_a_list_error(g, wire, tmp_path):
    """M59 (D.1): the guard makes the folder fresh; one already there (even empty, 0700) is no folder it made."""
    ready(g, PAN)
    dest(g).mkdir(parents=True, mode=0o700)
    os.chmod(dest(g), 0o700)
    refused(g, tmp_path, r"list error")


def test_a_devices_own_stop_is_not_a_same_maker_stop(g, wire):
    """M60: the device's own stop is the health-stopped wall's, not the run-wide one's."""
    ready(g, PAN)
    with g._lock:
        g._stopped_devices[key(g, PAN)] = {"maker": V["paloalto"], "patterns": ()}
        assert g._tier_halt(g._tier_plan[key(g, PAN)]) is None
