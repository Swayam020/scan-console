"""NEXT 343 T11 (spec v6 §2.1-2.2, §3, §4, §5.4; v6.1 §A.2, §A.10; T11 spec review lane-a-r0 MUST-3, SHOULD-7,
SHOULD-8): what the code does with the fragile tiers on.

Every test here sets FRAGILE_TIERS_ON True with monkeypatch (EMBEDDED_LIVE stays False): nothing in this file reads or
changes the shipped value, so the pins hold on any FRAGILE_TIERS_ON value. The world is the real Guard,
the real pipeline and the real `fragile` stage, with the stages before it faked (test_fragile_pipeline's way); only the
wire and subprocess layer the T7b tests fake is faked (lightwire.read and .check, the guard's `_run`, the nuclei help
probe), each call recorded, and any socket connect or process start that gets past those fakes fails the test.
Assertions are on the calls that reached each tiered address (the fake wire, the guard's `_run` argv) and on the guard's
audit log, never only on run.json `fragile`. Documentation addresses only."""
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path

import helpers
import pytest
import test_next343_t7b_door as t7b
from helpers import make_ctx, make_scope
from test_autofragile import write_run
from test_next343_t7a_guard import RULES, STANDARD
from test_next343_t7b_door import FIX, PAN, PAN2, ok, wire, wire_calls  # noqa: F401 (wire: fixture)

from scanengine import guard as guard_mod
from scanengine import area_words, healthjudge, pipeline, tiers
from scanengine import run as run_mod
from scanengine.grammar import Ctx, Refused
from scanengine.guard import Guard, TierSources
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult, fragile

REPO = Path(__file__).resolve().parents[1]
SLOW, LIGHT, ALONE = "slow-deep", "light-only", "leave-alone"
# the guard's audit names for a call that reaches a tiered address's wire, or a process the guard starts at one
# every tool the guard knows, at a fake path (its `_run` is faked): a deep call is refused by the guard, never by a missing tool
TOOL_PATHS = {"ping": "/bin/ping", **{t: f"/fake/{t}" for t in ("nuclei", "ssh-audit", "testssl", "testssl-mass", "httpx",
                                                                  "nmap", "nxc", "naabu", "arp-scan")}}

# --- the six-device world: one device of each outcome ---------------------------------------------------------------------
V = {"paloalto": "Palo Alto Networks", "apc": "American Power Conversion Corp", "tplink": "TP-LINK TECHNOLOGIES CO.,LTD.",
     "hikvision": "Hangzhou Hikvision Digital Technology Co.,Ltd.", "acme": "Acme Widgets Ltd",
     "fortinet": "Fortinet, Inc."}
PFX = {k: f"0040{i:02X}" for i, k in enumerate(V)}
OUI_TABLE = {PFX[k]: v for k, v in V.items()}
INF, UPS, RTR, CAM, OT, SITE = (f"192.0.2.{n}" for n in (50, 51, 52, 53, 54, 55))
DEVICES = [(INF, "paloalto", [22, 443]),        # network maker + SSH: infrastructure (I-CEIL-3, Ruling 4), templates fit
           (UPS, "apc", [80, 443]),             # power maker: truly_fragile (Ruling 3)
           (RTR, "tplink", [22, 80]),           # consumer router: nothing earned, truly_fragile (rule 4)
           (CAM, "hikvision", [80, 554]),       # camera maker: held by the ceiling, leave_alone (v6.1 A.2)
           (OT, "acme", [22, 502]),             # an OT signature port: leave_alone (Ruling 1)
           (SITE, "fortinet", [22])]            # on the site's scope.fragile: leave_alone
TIERED = tuple(ip for ip, _, _ in DEVICES)
# spec §2.1 table: one read per planned port and kind
TRULY_FRAGILE = {UPS: {(80, "http"): 1, (443, "tls"): 1, (443, "http"): 1},
                 RTR: {(22, "ssh"): 1, (80, "http"): 1}}
NOTHING = (CAM, OT, SITE)


def mac(k, n):
    return f"{PFX[k][0:2]}:{PFX[k][2:4]}:{PFX[k][4:6]}:00:00:{n:02x}"


def write_world(tmp_path, devices=DEVICES, run=None, csv=None):
    """The world's hosts.json and ports.json in `run` (tmp_path/run), its vendor table at `csv` (tmp_path/oui.csv)."""
    run = run or tmp_path / "run"
    run.mkdir(parents=True, exist_ok=True)
    hosts = [{"ip": ip, "family": "unix-like", "mac": mac(k, i + 1)} for i, (ip, k, _) in enumerate(devices)]
    write_run(run, hosts, {ip: ps for ip, _, ps in devices})
    csv = csv or tmp_path / "oui.csv"
    csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{PFX[k]},"{v}"\n' for k, v in V.items()))
    return run, csv


def world_guard(tmp_path, mode=SLOW, sources=True, devices=DEVICES):
    """The real Guard over the world: TierSources.mode as the CLI builds it (or no sources at all), SITE on the site's
    scope.fragile, the T12 template fixture tree, a fake nuclei path (its `_run` is faked)."""
    run, csv = write_world(tmp_path, devices)
    ts = (TierSources(rules=RULES, oui=csv, profile=STANDARD, ports_extra=(), mode=mode, fragile_deep=(),
                      ot_light=False) if sources else None)
    scope = make_scope(["192.0.2.0/24"], fragile=[f"{SITE}/32"])
    g = Guard(Ctx(scope, run, FIX), tmp_path / "audit.jsonl", TOOL_PATHS, tier_sources=ts)
    g._exclusion_stats = guard_mod.outside_fetch.ListStats(entries=0, walked=0, unreadable=0)
    return wire_calls(g)


@pytest.fixture
def on(wire, monkeypatch):  # noqa: F811 (the T7b fixture, imported)
    """The T7b fake wire with the tiers ON (monkeypatched, EMBEDDED_LIVE False), each wire call recorded, and a trap on
    any socket connect or process start that gets past the fakes."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", False)
    wire["reads"], wire["checks"], wire["escaped"], wire["seq"] = [], [], [], {}
    read, check = guard_mod.lightwire.read, guard_mod.lightwire.check

    def rec_read(ip, port, kind, **kw):
        wire["reads"].append((ip, port, kind))
        return read(ip, port, kind, **kw)

    def rec_check(ip, port, kind, **kw):
        wire["checks"].append((ip, port, kind))
        seq = wire["seq"].get((ip, port))
        if seq:                                     # a per-port list of check seconds (None: a failed check)
            wire["check"][(ip, port)] = seq.pop(0) if len(seq) > 1 else seq[0]
        return check(ip, port, kind, **kw)
    monkeypatch.setattr(guard_mod.lightwire, "read", rec_read)
    monkeypatch.setattr(guard_mod.lightwire, "check", rec_check)

    def trap(name):
        def escaped(*a, **k):
            wire["escaped"].append((name, a))
            raise AssertionError(f"{name} reached past the fakes: {a!r}")
        return escaped
    monkeypatch.setattr(socket, "create_connection", trap("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", trap("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", trap("socket.connect_ex"))
    monkeypatch.setattr(subprocess, "Popen", trap("subprocess.Popen"))
    return wire


def run_pipeline(tmp_path, g, world=None, oui_table=None, n=None, budget_s=None, parallel=1):
    """A standard run through the real pipeline (fake stages before `fragile`, as test_fragile_pipeline does; the
    ports stage writes the world), the real `fragile` stage, one device at a time under the shared fake clock
    (`parallel` None: the shipped default, fragile.PARALLEL_DEFAULT devices at a time)."""
    n = len(DEVICES) if n is None else n

    def ports(ctx):
        (world or write_world)(tmp_path)
        return StageResult("done", counts={"hosts": n})
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": n}), "ports": ports,
           **{s: (lambda ctx: StageResult("done")) for s in ("versions", "smb", "web", "login", "tls", "ssh", "wazuh")},
           "fragile": fragile.run}
    ctx = replace(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope), config_dir=REPO / "config",
                  intensity=replace(helpers.TODAY, fragile_devices_parallel=parallel), time_budget_s=budget_s)
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-12-04T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "ssh", "fragile", "wazuh", "analyse")})
    return pipeline.run_pipeline(state, ctx, oui_table or OUI_TABLE, reg)




def audit(path):
    return [json.loads(x) for x in Path(path).read_text().splitlines()] if Path(path).exists() else []


NETWORK = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})(?!\d)")   # a CIDR network anywhere in the text


def _address(ip: str) -> re.Pattern:
    """`ip` anywhere in a string, never inside a longer address or dotted number (safety review r3 nit B): no digit or
    dot before it, no digit after it and no '.' plus a digit after it (192.0.2.50.1 is a longer number, 192.0.2.50. a
    sentence's full stop). An address that is not IPv4 (an IPv6 one) is bounded by every hex digit, '.' and ':'."""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip):
        return re.compile(rf"(?<![\d.]){re.escape(ip)}(?!\d|\.\d)")
    return re.compile(rf"(?<![0-9A-Fa-f.:]){re.escape(ip)}(?![0-9A-Fa-f:]|\.\d)")


def _hits(text: str, ip: str) -> bool:
    """Whether one string names `ip`: the address with boundaries (`_address`: bare, in a URL, ip:port, [ip]:port,
    user@ip, quoted, glued to a flag, in a shell line; safety review r2 nit A, r3 nit B), or any CIDR network in it that
    holds the address. Never a substring of a longer address: 192.0.2.5 does not name 192.0.2.53."""
    if _address(ip).search(text):
        return True
    for net in NETWORK.findall(text):
        try:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def _mentions(value, ip) -> bool:
    """Whether any value inside `value` (lists, tuples, sets, dict keys and values, scalars) names `ip`. A value of a
    shape it does not know counts as naming it (fail closed: the pin goes red, never quiet)."""
    if value is None or type(value) in (bool, int, float):
        return False
    if type(value) is str:
        return _hits(value, ip)
    if type(value) in (list, tuple, set, frozenset):
        return any(_mentions(v, ip) for v in value)
    if type(value) is dict:
        return any(_mentions(k, ip) or _mentions(v, ip) for k, v in value.items())
    return True


def _names(line, ip) -> bool:
    """Whether an audit line names `ip` in ANY of its fields (args, ip, targets (guard `call`), device and ips (the
    health and plan lines), names, or a field added later), each a list or a scalar: not a fixed list of fields, so a
    line that puts the address somewhere new is still seen (safety review r1 nit 1, probe M5: `device: [CAM]`)."""
    return _mentions(line, ip)


def run_targets(g, among) -> list:
    """For each process the guard started (g.runs, in order), the set of `among` addresses its argv names. A run whose
    target is only in a list file (testssl-mass --file, nuclei -l) names none: an empty set, which no pin accepts."""
    return [{ip for ip in among if _mentions(list(r["argv"]), ip)} for r in g.runs]


def allowed_on(lines, ip) -> list:
    """Every ALLOWED line naming `ip` (any tool: an unknown one included), as (tool, port, step or kind): what the guard
    let reach the address, from its own audit log."""
    return [(x.get("tool"), x.get("port"), x.get("step") or x.get("kind")) for x in lines
            if x.get("result") == "ALLOWED" and _names(x, ip)]


def touched(w, g, ip):
    """Every wire or process call that names `ip`: light reads, checks (baseline, health, final), `_run` argv."""
    return {"reads": [r for r in w["reads"] if r[0] == ip], "checks": [c for c in w["checks"] if c[0] == ip],
            "runs": [(r["tool"], r["argv"]) for r in g.runs if any(_names({"args": [a]}, ip) for a in r["argv"])]}


def contact(w, g, lines, ips):
    """What reached each of `ips`: the fake wire, the guard's `_run` and its ALLOWED audit lines."""
    return {ip: {**touched(w, g, ip), "allowed": allowed_on(lines, ip)} for ip in ips}


NONE = {"reads": [], "checks": [], "runs": [], "allowed": []}
TIER_DOORS = {guard_mod.LIGHTREAD, guard_mod.HEALTH, guard_mod.TIERNUCLEI}


def record(state, ip):
    return next(d for d in state.fragile["devices"] if ip in d["ips"])


def plan_of(state):
    return {ip: d for d in (state.fragile_tiers or {}).get("devices", []) for ip in d["ips"]}


# --- the pins' own eyes: which audit lines and processes name an address (safety review r1 nit 1) ---------------------------
@pytest.mark.parametrize("line, hit", [
    pytest.param({"args": [INF]}, True, id="args-exact"),
    pytest.param({"args": [], "ip": INF}, True, id="ip-scalar"),
    pytest.param({"args": [], "targets": [f"https://{INF}:443"]}, True, id="targets-url-with-port"),
    pytest.param({"args": [], "targets": [f"{INF}:22"]}, True, id="targets-ip-port"),
    pytest.param({"args": [], "targets": INF}, True, id="targets-scalar"),
    pytest.param({"args": [], "device": [INF]}, True, id="device-list-probe-m5"),
    pytest.param({"args": [], "device": INF}, True, id="device-scalar"),
    pytest.param({"args": [], "ips": [UPS, INF]}, True, id="ips-list"),
    pytest.param({"args": [], "ips": (INF,)}, True, id="ips-tuple"),
    pytest.param({"args": [f"http://{INF}/"]}, True, id="url-with-path"),
    pytest.param({"args": [f"https://{INF}"]}, True, id="url-bare"),
    pytest.param({"args": ["192.0.2.48/29"]}, True, id="a-network-that-holds-it"),
    pytest.param({"args": [], "host": {"to": [INF]}}, True, id="a-field-added-later-nested"),
    pytest.param({"args": [], "device": object()}, True, id="a-shape-it-does-not-know-fails-closed"),
    pytest.param({"args": [f"{UPS},{INF}"]}, True, id="comma-joined-list"),
    pytest.param({"args": [], "targets": f"{UPS}:80,{INF}:443"}, True, id="comma-joined-ip-port"),
    pytest.param({"args": [f"--host={INF}"]}, True, id="flag-equals"),
    pytest.param({"args": ["--range=192.0.2.48/29"]}, True, id="flag-equals-network"),
    pytest.param({"args": [f"-u{INF}"]}, True, id="glued-short-flag"),
    pytest.param({"args": [f"--host{INF}:22"]}, True, id="glued-long-flag-ip-port"),
    pytest.param({"args": [f"-uhttps://{INF}:443"]}, True, id="glued-flag-url"),
    pytest.param({"args": ["-t192.0.2.48/29"]}, True, id="glued-flag-network"),
    pytest.param({"args": [], "targets": f"{UPS} {INF}"}, True, id="space-joined"),
    pytest.param({"args": [], "targets": f"{UPS}\t{INF}\n"}, True, id="tab-newline-joined"),
    pytest.param({"args": [f"-p 22 --hosts={UPS},{INF} -v"]}, True, id="one-string-command-line"),
    # safety review r3 nit B: the shapes the token split missed
    pytest.param({"args": [f"root@{INF}"]}, True, id="user-at"),
    pytest.param({"args": [f"root@{INF}:22"]}, True, id="user-at-port"),
    pytest.param({"args": [f"ssh://root@{INF}:22"]}, True, id="ssh-url-user-at-port"),
    pytest.param({"args": [f"[{INF}]:22"]}, True, id="bracketed-port"),
    pytest.param({"args": [f"'{INF}'"]}, True, id="single-quoted"),
    pytest.param({"args": [f'"{INF}"']}, True, id="double-quoted"),
    pytest.param({"args": [f"{INF};"]}, True, id="semicolon"),
    pytest.param({"args": [f"({INF})"]}, True, id="parenthesised"),
    pytest.param({"args": [f"host:{INF}"]}, True, id="host-colon"),
    pytest.param({"args": [f"--target:{INF}"]}, True, id="flag-colon"),
    pytest.param({"args": [f"{INF}."]}, True, id="sentence-full-stop"),
    pytest.param({"args": [f"ping {INF}; echo done"]}, True, id="in-a-shell-line"),
    pytest.param({"args": ["(192.0.2.48/29)"]}, True, id="parenthesised-network"),
    pytest.param({"args": ["192.0.2.5", "192.0.2.51", "192.0.2.500"]}, False, id="near-miss-addresses"),
    pytest.param({"args": ["root@192.0.2.500", "[192.0.2.5]:22", "'192.0.2.501'", "(192.0.2.5)", "host:1192.0.2.50"]},
                 False, id="near-miss-new-shapes"),
    pytest.param({"args": ["192.0.2.50.1", "192.0.2.192.0.2.50", "192.0.2.50.17:22", "1.192.0.2.50"]}, False,
                 id="near-miss-a-longer-dotted-number"),
    pytest.param({"args": ["(192.0.2.0/30)", "root@192.0.2.52/31", "192.0.2.48/33", "192.0.2.300/24"]}, False,
                 id="near-miss-networks-in-new-shapes"),
    pytest.param({"args": ["192.0.2.5,192.0.2.500", "192.0.2.501:50,192.0.2.5:50"]}, False, id="near-miss-comma-joined"),
    pytest.param({"args": ["--host=192.0.2.500", "--host=192.0.2.5"]}, False, id="near-miss-flag-equals"),
    pytest.param({"args": ["-u192.0.2.500", "-u192.0.2.5", "--host192.0.2.501:50", "-uhttps://192.0.2.500/"]}, False,
                 id="near-miss-glued-flags"),
    pytest.param({"args": [], "targets": "192.0.2.5 192.0.2.500 1192.0.2.50 x192.0.2.500"}, False,
                 id="near-miss-space-joined"),
    pytest.param({"args": ["--range=192.0.2.0/30", "-t192.0.2.52/31", "a,b=c d", ",", "=", " ", ""]}, False,
                 id="near-miss-other-networks-and-bare-separators"),
    pytest.param({"args": ["192.0.2.0/30", "/data/run/x.log", "-p", "50"]}, False, id="other-network-paths-flags"),
    pytest.param({"args": [], "ip": None, "port": 50, "sample": 2, "ok": True}, False, id="numbers-none-bools"),
    pytest.param({"args": [f"https://{UPS}:443"], "device": [RTR], "ips": [CAM]}, False, id="other-addresses-only")])
def test_names_sees_the_address_in_every_field_and_shape(line, hit):
    assert _names(line, INF) is hit


def test_an_allowed_line_naming_the_address_only_in_device_is_counted():
    """Probe M5 of safety review r1: an ALLOWED health line with empty args and `device: [CAM]` is contact with CAM."""
    lines = [{"result": "ALLOWED", "tool": "health", "args": [], "device": [CAM], "step": "baseline"}]
    assert allowed_on(lines, CAM) == [("health", None, "baseline")] and allowed_on(lines, INF) == []


def test_run_targets_reads_each_process_argv_and_a_list_file_run_names_nothing():
    g = type("G", (), {"runs": [{"tool": "ping", "argv": ["ping", "-c1", INF]},
                                {"tool": "nuclei", "argv": ["nuclei", "-l", "/run/targets.txt"]},
                                {"tool": "nuclei", "argv": ["nuclei", "-u", f"https://{UPS}:443", "-u", INF]}]})()
    assert run_targets(g, TIERED) == [{INF}, set(), {INF, UPS}]


# --- A2: the tiers on a slow-deep site, end to end, through the wire and the audit log ----------------------------------------
def test_a2_each_tier_gets_exactly_its_calls_and_nothing_else_reaches_a_tiered_address(tmp_path, on):
    """Spec v6 §2.2 table, tiers on, a slow-deep site. truly_fragile (a UPS, Ruling 3; a consumer router with nothing
    earned, rule 4): exactly its planned light reads (one ssh line / TLS handshake / GET per planned port and kind, §2.1),
    no baseline, health check, ping, final check, tier nuclei or any other process. leave_alone (a camera held by the
    ceiling, an OT device, a scope.fragile address): nothing at all. infrastructure: light reads, baseline, one health
    check, one tier nuclei call, the final check, in that order. Asserted on the fake wire, the guard's `_run` and its
    ALLOWED audit lines (the guard's own record of what reached each address), not on run.json `fragile`."""
    g = world_guard(tmp_path)
    state = run_pipeline(tmp_path, g)
    assert state.stages["fragile"].state == "done", state.stages["fragile"]
    plan = plan_of(state)
    assert plan[INF]["tier"] == tiers.INFRASTRUCTURE
    assert plan[UPS]["tier"] == plan[RTR]["tier"] == tiers.TRULY_FRAGILE
    assert all(plan[ip]["tier"] == tiers.LEAVE_ALONE for ip in NOTHING) and plan[CAM].get("held") == "camera"
    lines = audit(g.audit_path)
    got = contact(on, g, lines, TIERED)
    assert on["escaped"] == []

    inf = got[INF]
    assert [t for t, _, _ in inf["allowed"]] == ["lightread"] * 3 + ["health", "health", "ping", "health", "nuclei",
                                                                     "health", "ping"]
    assert [s for t, _, s in inf["allowed"] if t == "health"] == ["baseline", "baseline", "check", "final"]
    assert sorted((p, k) for _, p, k in inf["reads"]) == [(22, "ssh"), (443, "http"), (443, "tls")]
    assert [t for t, _ in inf["runs"]] == ["ping", "nuclei", "ping"]
    assert record(state, INF)["steps_run"] == ["light reads", "baseline", "templates", "final check"]

    for ip, want in TRULY_FRAGILE.items():
        t = got[ip]
        assert Counter((p, k) for _, p, k in t["reads"]) == Counter(want), ip
        assert Counter(t["allowed"]) == Counter({("lightread", p, k): n for (p, k), n in want.items()}), ip
        assert t["checks"] == [] and t["runs"] == [], ip
        assert record(state, ip)["steps_run"] == ["light reads"], ip
    for ip in NOTHING:
        assert got[ip] == NONE, ip
        assert record(state, ip)["steps_run"] == [] and record(state, ip)["reads"] == [], ip
    # nothing but the tier doors and their two processes reached any tiered address; every process was INF's
    assert {t for c in got.values() for t, _, _ in c["allowed"]} <= TIER_DOORS | {"nuclei", "ping"}
    assert {r["tool"] for r in g.runs} == {"nuclei", "ping"}
    assert run_targets(g, TIERED) == [{INF}] * len(g.runs)         # each process names INF and no other address


def test_a2_light_only_caps_the_infrastructure_device_to_its_light_reads(tmp_path, on):
    """N-4 / MODE_CAP (guard.py MODE_CAP): a light-only site caps every tier at truly_fragile, so the device that is
    infrastructure on a slow-deep site gets its three light reads and nothing else (no baseline, health check, ping,
    tier nuclei, final check); every other device gets what it gets on a slow-deep site."""
    g = world_guard(tmp_path, mode=LIGHT)
    state = run_pipeline(tmp_path, g)
    assert state.stages["fragile"].state == "done", state.stages["fragile"]
    plan = plan_of(state)
    assert plan[INF]["tier"] == plan[UPS]["tier"] == plan[RTR]["tier"] == tiers.TRULY_FRAGILE
    got = contact(on, g, audit(g.audit_path), TIERED)
    assert on["escaped"] == [] and g.runs == []
    assert Counter(got[INF]["allowed"]) == Counter([("lightread", 22, "ssh"), ("lightread", 443, "tls"),
                                                    ("lightread", 443, "http")])
    assert got[INF]["checks"] == [] and record(state, INF)["steps_run"] == ["light reads"]
    for ip, want in TRULY_FRAGILE.items():
        assert Counter(got[ip]["allowed"]) == Counter({("lightread", p, k): n for (p, k), n in want.items()}), ip
        assert got[ip]["checks"] == [], ip
    assert all(got[ip] == NONE for ip in NOTHING)


CONTROL = "192.0.2.60"          # in scope, in no device's plan, not fragile: the guard's deep calls reach it


def deep_calls(g, ip):
    """(tool, args) for each deep call a probe stage makes (test_guard_fragile.deep_calls' shapes), aimed at `ip`; the
    TLS sweep (testssl-mass) gets a one-line targets file. Output paths inside the run folder."""
    out = lambda name: str(g.ctx.run_dir / name)
    return [("ssh-audit", ["-j", "-p", "22", ip]),
            ("testssl", ["--quiet", "--protocols", "--jsonfile", out("t.json"), f"{ip}:443"]),
            ("testssl-mass", None),
            ("nuclei", ["-u", f"https://{ip}:443", "-as", "-jle", out("n.jsonl")]),
            ("httpx", ["-json", "-silent", "-u", f"https://{ip}:443", "-o", out("h.json")]),
            ("nmap", ["-sV", "-Pn", "-n", "-p", "22", "-oX", out("v.xml"), ip]),
            ("nxc", ["smb", ip])]


def _call(g, tool, args, ip):
    if tool != "testssl-mass":
        return g.call(tool, args, "x.log")
    from test_guard_fragile import write_targets
    path = write_targets(g.ctx, f"{ip}:443")
    try:
        return g.call("testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"], "tls/testssl-mass.log")
    finally:
        os.remove(path)


def test_a2_no_ssh_audit_testssl_sweep_or_other_deep_call_reaches_a_tiered_address(tmp_path, on):
    """T11 spec review SHOULD-7: with the tiers on and the plan live (after the slow-deep run above), the guard's own
    deep-call wall still refuses ssh-audit, testssl, the testssl-mass sweep, nuclei through `call`, httpx, nmap -sV and
    nxc on every tiered address, the infrastructure device included (I15, #10: only the tier doors reach them), and no
    process starts; the same calls on an in-scope address that is not fragile are let through (the wall is not just a
    broken guard). T7c's TLS sweep door and NEXT 437 are not built: no tier door runs testssl or ssh-audit."""
    g = world_guard(tmp_path)
    state = run_pipeline(tmp_path, g)
    assert state.stages["fragile"].state == "done" and plan_of(state)[INF]["tier"] == tiers.INFRASTRUCTURE
    before = list(g.runs)
    for ip in TIERED:
        for tool, args in deep_calls(g, ip):
            with pytest.raises(Refused):
                _call(g, tool, args, ip)
            line = audit(g.audit_path)[-1]
            assert (line["result"], line["tool"]) == ("REFUSED", tool), (ip, tool, line)
            assert f"only discovery and port listing may touch {ip}" in line["reason"], (ip, tool, line)
    assert g.runs == before and on["escaped"] == []
    for tool, args in deep_calls(g, CONTROL):
        _call(g, tool, args, CONTROL)
        assert audit(g.audit_path)[-1]["result"] == "ALLOWED", tool
    assert [r["tool"] for r in g.runs[len(before):]] == [t for t, _ in deep_calls(g, CONTROL)]


def test_a2_promotion_a_unifi_os_title_promotes_a_rule_4_device_today(tmp_path, on):
    """v6.1 A.10, T11 spec review MUST-2. GATED ON THE OWNER'S REAL-DEVICE CHECK: ruling 343-T4-PICKS (2) keeps the
    UniFi / UniFi OS titles (UniFi OS also fronts Protect camera recorders), the Cisco SSH banner and cisco-IOS gated on
    a check against real devices before T11; R21 checked strings, not devices. This pins what the code does TODAY, not a
    ruling: a device that is truly_fragile by rule 4 (a consumer-router maker, nothing earned) whose GET / answers with
    the title "UniFi OS" is promoted to infrastructure (rule 5, product pattern net-ubiquiti-unifi, earning class
    network), audited MOVED first, and the tier nuclei door's basis for it is the infrastructure one. In this fixture
    tree no tier template fits UniFi, so only its two light reads reached it; with a template for the UniFi Network
    Application (tiers.PRODUCTS: ui/unifi_network_application) in the site's tree it would get the infrastructure
    steps (baseline, health check, tier nuclei, final check)."""
    on["answers"][(RTR, 80, "http")] = ok("http", title="UniFi OS")
    g = world_guard(tmp_path)
    state = run_pipeline(tmp_path, g)
    rtr = plan_of(state)[RTR]
    assert (rtr["tier"], rtr["rule"], rtr["earned"], rtr["held"]) == (tiers.INFRASTRUCTURE, 5, "network", None)
    assert rtr["moves"] == [{"from": tiers.TRULY_FRAGILE, "to": tiers.INFRASTRUCTURE,
                             "why": "infrastructure: product pattern net-ubiquiti-unifi"}]
    lines = audit(g.audit_path)
    moved = [x for x in lines if x.get("result") == "MOVED" and x.get("ips") == [RTR]]
    assert [(x["from"], x["to"]) for x in moved] == [(tiers.TRULY_FRAGILE, tiers.INFRASTRUCTURE)]
    basis = g.tier_template_basis(RTR)
    assert basis[0] == tiers.INFRASTRUCTURE and basis[2] == ("net-ubiquiti-unifi",) and basis[3] == "network"
    got = contact(on, g, lines, [RTR, INF])
    assert Counter(got[RTR]["allowed"]) == Counter([("lightread", 22, "ssh"), ("lightread", 80, "http")])
    assert got[RTR]["checks"] == [] and got[RTR]["runs"] == []
    assert {"step": "template steps", "target": None, "reason": "no tier template fits this device"} in \
        record(state, RTR)["steps_skipped"]
    assert "nuclei" in [t for t, _, _ in got[INF]["allowed"]]          # not vacuous: the template step ran elsewhere
    assert g.runs and run_targets(g, TIERED) == [{INF}] * len(g.runs)  # every process the run started was INF's


def test_a2_promotion_a_unifi_protect_title_does_not_promote_and_does_not_hold_today(tmp_path, on):
    """The same device answering "UniFi Protect" (the camera recorder's console): TODAY it is neither promoted nor held;
    it stays truly_fragile by rule 4 (no move, held None), so nothing beyond its two light reads reaches it. The T11
    spec review (MUST-2) asks for this case to end held or leave_alone; no hold pattern matches the title today. Pinned
    so a change to either is a visible decision (gated on the owner's real-device check, ruling 343-T4-PICKS (2))."""
    on["answers"][(RTR, 80, "http")] = ok("http", title="UniFi Protect")
    g = world_guard(tmp_path)
    state = run_pipeline(tmp_path, g)
    rtr = plan_of(state)[RTR]
    assert (rtr["tier"], rtr["rule"], rtr["held"], rtr["moves"]) == (tiers.TRULY_FRAGILE, 4, None, [])
    lines = audit(g.audit_path)
    assert not [x for x in lines if x.get("result") == "MOVED" and x.get("ips") == [RTR]]
    got = contact(on, g, lines, [RTR])[RTR]
    assert Counter(got["allowed"]) == Counter([("lightread", 22, "ssh"), ("lightread", 80, "http")])
    assert got["checks"] == [] and got["runs"] == [] and record(state, RTR)["steps_run"] == ["light reads"]
    assert g.runs and run_targets(g, TIERED) == [{INF}] * len(g.runs)  # every process the run started was INF's


# --- A3: the health stop (§3, Ruling 2; T11 spec review SHOULD-8) ------------------------------------------------------------
def run_t7b_world(tmp_path, on, checks, parallel=1, setup=None):
    """The T7b world (PAN and PAN2: Palo Alto, templates fit; FW, ZYX, DRAY, a camera, a router) through the real
    pipeline and stage, PAN's port 443 check seconds from `checks` (its two baseline samples, then each later check);
    `setup(g)` runs on the guard before the run."""
    g = wire_calls(t7b.make(tmp_path))
    if checks:
        on["seq"][(PAN, 443)] = list(checks)
    if setup is not None:
        setup(g)
    state = run_pipeline(tmp_path, g, world=lambda tp: t7b.make(tp), oui_table={t7b.PFX[k]: v for k, v in t7b.V.items()},
                         n=len(t7b.DEVICES), parallel=parallel)
    assert state.stages["fragile"].state in ("done", "partial"), state.stages["fragile"]
    assert on["escaped"] == []
    return g, state, audit(g.audit_path)


def nuclei_on(lines, ip):
    return [x for x in allowed_on(lines, ip) if x[0] == "nuclei"]


# the rule (healthjudge.verdict): slow = seconds > max(SLOW_FACTOR x baseline, baseline + SLOW_FLOOR_S)
@pytest.mark.parametrize("base, seconds, verdict", [
    pytest.param(0.02, 0.26, healthjudge.SLOW, id="slow-past-the-floor"),
    pytest.param(0.10, 0.31, healthjudge.SLOW, id="slow-past-3x"),
    pytest.param(0.010, 0.111, healthjudge.SLOW, id="slow-just-past-the-floor"),
    pytest.param(0.010, 0.090, healthjudge.PASS, id="9x-baseline-but-under-the-100ms-floor-passes"),
    pytest.param(0.10, 0.29, healthjudge.PASS, id="under-3x-passes"),
    pytest.param(0.02, None, healthjudge.FAILED, id="one-failed-check")])
def test_a3_the_health_rule_on_the_wire(tmp_path, on, base, seconds, verdict):
    """Spec v6 §3 with the tiers on, through the real pipeline, stage and Guard: the check before the tier nuclei call is
    judged by max(3 x baseline, baseline + 100 ms) (not 3 x baseline alone), and ONE failed check stops. A stop: no tier
    nuclei call starts on the device, its audit has the health STOPPED line, the stage records why, and no final check
    follows (no deep step started); Ruling 2: the guard refuses PAN2's (same maker) deep steps after it, though PAN2 is
    not itself stopped, and (lane r1, safety final MINOR-2) its baseline too. A pass: the call starts, then the final check comes after the device's last deep step,
    and PAN2 gets its own call."""
    g, state, lines = run_t7b_world(tmp_path, on, [base, base, seconds])
    pan = record(state, PAN)
    # the whole run: every process the guard started names exactly one address, and that address is infrastructure
    infra = {ip for ip, d in plan_of(state).items() if d["tier"] == tiers.INFRASTRUCTURE}
    assert PAN in infra and g.runs
    assert all(len(t) == 1 and t <= infra for t in run_targets(g, t7b.AUTO)), list(zip(g.runs, run_targets(g, t7b.AUTO)))
    check = [x for x in lines if x.get("result") == "RESULT" and x.get("tool") == guard_mod.HEALTH
             and x.get("step") == "check" and x.get("ip") == PAN]
    assert [x["verdict"] for x in check][:1] == [verdict]
    if verdict == healthjudge.PASS:
        assert PAN not in g._health_stopped and "templates" in pan["steps_run"]
        assert nuclei_on(lines, PAN) and nuclei_on(lines, PAN2)
        order = [(x.get("result"), x.get("tool"), x.get("step")) for x in lines if _names(x, PAN)]
        last_call = max(i for i, o in enumerate(order) if o == ("ALLOWED", "nuclei", None))
        assert ("FINAL", guard_mod.HEALTH, None) in order[last_call:]
        assert ("ALLOWED", guard_mod.HEALTH, "final") in order[last_call:]
        assert pan["steps_run"][-1] == "final check"
        return
    assert PAN in g._health_stopped
    assert [x for x in lines if x.get("result") == "STOPPED" and x.get("tool") == guard_mod.HEALTH
            and PAN in (x.get("device") or [])]
    assert nuclei_on(lines, PAN) == [] and nuclei_on(lines, PAN2) == []
    assert "templates" not in pan["steps_run"]
    assert any(f"health check before the call did not pass ({verdict})" in (s["reason"] or "")
               for s in pan["steps_skipped"] if s["step"] == "templates"), pan["steps_skipped"]
    pan2 = record(state, PAN2)
    assert "templates" not in pan2["steps_run"] and "baseline" not in pan2["steps_run"] and PAN2 not in g._health_stopped
    assert any("run-wide stop: same maker as a stopped device" in (s["reason"] or "")
               for s in pan2["steps_skipped"] if s["step"] == "baseline"), pan2["steps_skipped"]
    # no deep step on PAN, so no final check either (guard.final_check: "no deep step on its device")
    assert not [x for x in lines if x.get("result") == "FINAL" and PAN in (x.get("device") or [])]
    # T11 lane r1 (safety final MINOR-2; pen ruling S1, fail closed): after PAN's stop
    # nothing new reaches PAN2 but its light reads (done before any deep step): its baseline is refused at the guard's
    # health door, so no sample, ping, check, tier call or final check reaches it
    assert [(t, s) for t, _, s in allowed_on(lines, PAN2) if t != "lightread"] == []
    assert [c for c in on["checks"] if c[0] == PAN2] == []
    assert [x for x in lines if x.get("result") == "REFUSED" and x.get("tool") == guard_mod.HEALTH
            and _names(x, PAN2) and "run-wide stop: same maker" in x.get("reason", "")]
    assert not [x for x in lines if x.get("tool") == guard_mod.TIERNUCLEI and _names(x, PAN2)]


def silent_after_its_call(on, ip=PAN):
    """A `setup`: once `ip`'s first tier nuclei call has run, every port check of `ip` fails and its ping exits 1, so its
    final check finds it stopped answering entirely (healthjudge.ENTIRELY: the run-wide stop RUN_HALT_SILENT)."""
    def setup(g):
        run = g._run

        def during():
            if any(f"://{ip}:" in a for a in g.runs[-1]["argv"]):
                for port in next(ps for x, _, ps in t7b.DEVICES if x == ip):
                    on["check"][(ip, port)] = None
                on["silent"] = True
        g.during = during

        def ping_lost(tool, args, argv, *a, **k):
            rc = run(tool, args, argv, *a, **k)
            return 1 if tool == "ping" and on.get("silent") and ip in argv else rc
        g._run = ping_lost
    return setup


def test_a3_one_device_silent_entirely_stops_every_later_step_end_to_end(tmp_path, on):
    """Tests review r1 MINOR-1, through the real pipeline, stage and Guard: PAN's final check is lost on every port and
    the ping, so the guard sets the run-wide stop RUN_HALT_SILENT; PAN2 (next in the plan) gets no tier nuclei call and
    (safety final MINOR-2) no baseline either: its health door line is REFUSED with RUN_HALT_SILENT, not "same maker"
    (PAN was never health-stopped), and its record says why."""
    g, state, lines = run_t7b_world(tmp_path, on, [], setup=silent_after_its_call(on))
    final = [x for x in lines if x.get("result") == "FINAL" and PAN in (x.get("device") or [])]
    assert [x["verdict"] for x in final] == [healthjudge.ENTIRELY] and g._run_halt == guard_mod.RUN_HALT_SILENT
    assert PAN not in g._health_stopped and nuclei_on(lines, PAN) and nuclei_on(lines, PAN2) == []
    assert [(t, s) for t, _, s in allowed_on(lines, PAN2) if t != "lightread"] == []
    refused = [x for x in lines if x.get("result") == "REFUSED" and _names(x, PAN2) and x.get("tool") in TIER_DOORS]
    assert refused and {x["reason"] for x in refused} == {guard_mod.RUN_HALT_SILENT}
    pan2 = record(state, PAN2)
    assert "baseline" not in pan2["steps_run"] and "templates" not in pan2["steps_run"]
    assert any(guard_mod.RUN_HALT_SILENT in (s["reason"] or "") for s in pan2["steps_skipped"]), pan2["steps_skipped"]


def watch_gates(g) -> list:
    """Each door gate that let a step on (the health door's, the tier door's: both under the guard's lock), with the
    guard's stop state read at that very moment, under the same lock: (gate, ip, port, run-wide stop, health-stopped)."""
    seen = []
    for name in ("_health_gate", "_tier_gate"):
        real = getattr(g, name)

        def gate(ip, port, *a, _real=real, _name=name, **k):
            out = _real(ip, port, *a, **k)
            seen.append((_name, ip, port, g._run_halt, frozenset(g._health_stopped)))
            return out
        setattr(g, name, gate)
    return seen


@pytest.mark.parametrize("how", ["health-stop", "silent-entirely"])
def test_a3_the_stops_hold_at_the_default_parallel_whatever_the_order(tmp_path, monkeypatch, on, how):
    """Tests review r1 MINOR-4: the shipped fragile_devices_parallel (fragile.PARALLEL_DEFAULT, 8 devices at a time), not
    one at a time: PAN's health stop (one failed check) or PAN going silent entirely, with the other workers beside it.
    No gate lets a new step on (baseline, check or tier call; final checks are owed, so not counted) once the stop that
    covers its device is set: the run-wide stop for every device, the health stop for PAN's family (PAN, PAN2: same
    maker). Each gate's state is read under the guard's own lock, the one its decision was made under. PAN2's worker
    waits (threading.Event) for PAN's stop before its baseline, so the stop is certain to come first for it (not
    vacuous); every other device runs in whatever order the workers take."""
    import threading
    seen, widths, stopped = [], [], threading.Event()
    real = fragile._parallel
    monkeypatch.setattr(fragile, "_parallel", lambda ctx: widths.append(real(ctx)) or widths[-1])

    def setup(g):
        seen.append(watch_gates(g))
        if how == "silent-entirely":
            silent_after_its_call(on)(g)
        baseline = g.baseline

        # C2: Set the Event where the stop is actually set, not in a gate that may not be called again
        if how == "health-stop":
            # _health_stop_record is called after a failed health check
            real_stop = g._health_stop_record
            def stop_with_signal(device, ip, port, reason, base, seconds, now):
                rec = real_stop(device, ip, port, reason, base, seconds, now)
                if ip == PAN:
                    stopped.set()
                return rec
            g._health_stop_record = stop_with_signal
        else:
            # For silent-entirely, _run_halt is set in _final_keep when verdict is ENTIRELY
            real_final = g._final_keep
            def final_with_signal(device, todo, results, ping, cut=False):
                record, over = real_final(device, todo, results, ping, cut=cut)
                if device.ips == (PAN,) and g._run_halt == guard_mod.RUN_HALT_SILENT:
                    stopped.set()
                return record, over
            g._final_keep = final_with_signal

        def after_the_stop(ip, port):
            if ip == PAN2:
                ok = stopped.wait(timeout=30.0)  # C2: assert the wait succeeded
                assert ok, "PAN2 baseline started before PAN's stop was set"
            return baseline(ip, port)
        g.baseline = after_the_stop
    checks = [0.02, 0.02, None] if how == "health-stop" else []
    g, state, lines = run_t7b_world(tmp_path, on, checks, parallel=None, setup=setup)
    assert fragile.PARALLEL_DEFAULT == 8 and set(widths) == {8}
    gates = seen[0]
    assert PAN in {ip for _, ip, port, _, _ in gates if port is not None}
    assert [x for x in lines if x.get("result") == "REFUSED" and _names(x, PAN2) and "run-wide stop" in x.get("reason", "")]
    family = {PAN, PAN2}
    if how == "health-stop":
        assert PAN in g._health_stopped and nuclei_on(lines, PAN) == []
        late = [x for x in gates if x[2] is not None and x[1] in family and PAN in x[4]]
    else:
        assert g._run_halt == guard_mod.RUN_HALT_SILENT and nuclei_on(lines, PAN)
        late = [x for x in gates if x[2] is not None and x[3] is not None]
    assert late == [], late
    assert on["escaped"] == []


# --- A0: the safety argument itself (T11 spec review MUST-3): no mode, or leave-alone, touches nothing new --------------------
A0_RANGE = "192.0.2.48/29"      # the world's six devices; inside the CLI test site's scope.allow and its approval


def cli_run(tmp_path, monkeypatch, w, site_text="", more=(), eng_keys=None, budget_s=None, failed=()):
    """`scan run --profile standard` through the real CLI: the site.yml keys, the engagement's keys and `--fragile` go
    through engagement.fragile_settings and cli.tier_sources_for into the real Guard, exactly as a run builds them.
    Only `cli.run_pipeline` is wrapped: it hands the CLI's own state and context (and so the CLI-built guard, with the
    fake `_run`) to the real pipeline with the stages before `fragile` faked (the ports stage writes the world into the
    CLI's run folder) and the real `fragile` stage. The report stage runs for real up to its two PDF prints: the browser
    lookup says none (the CLI's start warning is said on every machine) and `report.render_pdf` writes a stand-in PDF
    with no process, so the stage is `done` whether or not this machine has a browser (suite.sh exports CHROME_PATH, a
    focused run finds none) and the Popen trap stays whole. Returns (rc, guard, state, contact with every tiered address,
    the calls that got past the fakes). `failed`: the stages the caller expects failed (then rc 1)."""
    import test_cli as tc
    import yaml

    from scanengine import cli, engagement, oui, report
    site = tc.use_site(tmp_path, monkeypatch)
    if site_text:
        (site.dir / "site.yml").write_text((site.dir / "site.yml").read_text() + site_text)
    tc.approve(site, profiles=("quick", "standard"))
    if eng_keys:
        f = site.engagements_dir() / f"{tc.EID}.yml"
        doc = yaml.safe_load(f.read_text())
        doc.pop("checksum")
        doc |= eng_keys
        doc["checksum"] = engagement.checksum(doc, tc.EID, site.name)
        f.write_text(yaml.safe_dump(doc, sort_keys=False))
    seen = {}
    start = {k: len(w[k]) for k in ("reads", "checks", "escaped")}

    def real_pipeline(state, ctx, oui_table, registry=None):
        g = wire_calls(ctx.guard)
        g._exclusion_stats = guard_mod.outside_fetch.ListStats(entries=0, walked=0, unreadable=0)
        seen["guard"] = g

        def ports(c):
            write_world(tmp_path, run=c.run_dir, csv=Path(oui.DEFAULT_OUI))   # the vendor table tier sources read
            return StageResult("done", counts={"hosts": len(DEVICES)})
        reg = {**{s: (lambda c: StageResult("done")) for s in pipeline.STAGE_ORDER}, "ports": ports,
               "fragile": fragile.run}
        ctx = replace(ctx, intensity=replace(ctx.intensity, fragile_devices_parallel=1), time_budget_s=budget_s)
        return pipeline.run_pipeline(state, ctx, OUI_TABLE, reg)
    monkeypatch.setattr(cli, "run_pipeline", real_pipeline)
    printed = []

    def no_browser_print(html_path, pdf_path, chrome=None, **_kw):
        printed.append((Path(html_path).name, Path(pdf_path).name, chrome))
        Path(pdf_path).write_bytes(b"%PDF-1.4\n% stand-in: no browser in the A0 harness\n")
        return pdf_path
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    monkeypatch.setattr(report, "render_pdf", no_browser_print)
    # the CLI's one `ip -4 route get` (a local routing-table read, no packet): answered here, under the Popen trap
    monkeypatch.setattr(cli, "scanner_route_for", lambda target: ("192.0.2.6", "eth0"))
    rc = cli.main(tc.run_args("--profile", "standard", "--range", A0_RANGE, *more))
    g = seen["guard"]
    state = RunState.load(g.ctx.run_dir)
    # every stage ran or skipped as planned, the report stage included: its two prints were the stand-in's, no browser's
    assert rc == (1 if failed else 0), (rc, state.stages)
    assert [n for n, st in state.stages.items() if st.state == "failed"] == list(failed), state.stages
    assert state.stages["report"].state == "done", state.stages["report"]
    assert printed == [("report.html", "report.pdf", None), ("annex.html", "annex.pdf", None)], printed
    sliced = {k: w[k][start[k]:] for k in ("reads", "checks", "escaped")}
    return rc, g, state, contact(sliced, g, audit(g.audit_path), TIERED), sliced["escaped"]


A0_CASES = [pytest.param("", (), None, id="no-fragile-mode"),
            pytest.param(f"fragile_mode: {ALONE}\n", (), None, id="explicit-leave-alone"),
            pytest.param(f"fragile_mode: {ALONE}\n", ("--fragile", SLOW), None, id="leave-alone-site-cli-slow-deep"),
            pytest.param(f"fragile_mode: {ALONE}\n", (), {"fragile_mode": SLOW}, id="leave-alone-site-engagement-slow-deep")]


@pytest.mark.parametrize("budget_s", [pytest.param(1, id="budget-fits-nothing"), pytest.param(None, id="no-budget")])
@pytest.mark.parametrize("site_text, more, eng_keys", A0_CASES)
def test_a0_no_mode_or_leave_alone_reaches_nothing_more_with_the_tiers_on(tmp_path, monkeypatch, on, site_text, more,
                                                                          eng_keys, budget_s):
    """MUST-3 (i): a site with no fragile_mode, an explicit leave-alone, and a leave-alone site that the CLI's
    `--fragile slow-deep` or the engagement's fragile_mode slow-deep tries to raise: through the real CLI build path the
    guard has no tier sources; with the tiers ON the guard's audit has no lightread / health (baseline, check, final) /
    tiernuclei line, and the calls that reach the world's fragile addresses (wire, processes, ALLOWED lines) are
    exactly those of the same run with the tiers OFF (none). The stage is the no-sources skip (SHOULD-4: under a time
    budget that fits nothing, still not a budget skip), worded as the site's own leave-alone choice (lane r1 MINOR-3:
    "not part of this scan", the run not partial). Tests review r1 NIT-2: also with no time budget at all, where a slow-deep
    plan built by mistake would not be capped, so the contact check below is load-bearing."""
    rc, g, state, got_on, escaped = cli_run(tmp_path / "on", monkeypatch, on, site_text, more, eng_keys,
                                            budget_s=budget_s)
    assert rc == 0 and escaped == [] and g.tier_sources is None and g.runs == []
    lines = audit(g.audit_path)
    assert [x for x in lines if x.get("tool") in TIER_DOORS] == []
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("skipped", area_words.FRAGILE_LEFT_ALONE) and state.fragile is None
    assert area_words.configured_off(st.state, st.reason) and state.state == "done"
    assert "fragile" not in run_mod.budget_skipped(state)

    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    rc, g_off, state_off, got_off, escaped = cli_run(tmp_path / "off", monkeypatch, on, site_text, more, eng_keys,
                                                     budget_s=budget_s)
    assert rc == 0 and escaped == [] and g_off.runs == [] and "fragile" not in state_off.stages
    assert got_on == got_off == {ip: NONE for ip in TIERED}


def test_a0_a_hand_typed_fragile_stage_on_a_no_mode_site_reaches_nothing(tmp_path, monkeypatch, on):
    """Tests review r1 MINOR-3: the console's shape, `--stages discover,ports,fragile` (a stale or hand-made post, kept
    with the tiers on; `fragile` needs ports, ports needs discover), on a site with no fragile_mode, no time budget: the
    stage is planned and reached, the guard has no tier sources, the stage is the site's leave-alone skip, and nothing
    reaches any tiered address."""
    rc, g, state, got, escaped = cli_run(tmp_path, monkeypatch, on, "", ("--stages", "discover,ports,fragile"))
    assert escaped == [] and g.tier_sources is None and g.runs == [] and got == {ip: NONE for ip in TIERED}
    assert [x for x in audit(g.audit_path) if x.get("tool") in TIER_DOORS] == []
    assert state.stages["ports"].state == "done" and "ssh" not in state.stages
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("skipped", area_words.FRAGILE_LEFT_ALONE) and state.state == "done"


@pytest.mark.parametrize("site_text", ["fragile_mode: deep-please\n", "fragile_mode: Slow-Deep\n",
                                       f"fragile_mode: [{SLOW}]\n", "fragile_mode: ''\n"])
def test_a0_a_fragile_setting_that_did_not_read_reaches_nothing_and_is_a_gap(tmp_path, monkeypatch, on, capsys,
                                                                             site_text):
    """Lane r1 sfh MINOR-3 through the real CLI: a site.yml fragile_mode that does not read (with `--fragile slow-deep`
    asking for more) builds no tier sources and reaches nothing, and is never quiet: the stage is failed with the
    settings' own error, run.json `fragile` is that error record, the run is partial (rc 1), and stderr said it."""
    rc, g, state, got, escaped = cli_run(tmp_path, monkeypatch, on, site_text, ("--fragile", SLOW), failed=("fragile",))
    assert escaped == [] and g.tier_sources is None and g.runs == [] and got == {ip: NONE for ip in TIERED}
    assert [x for x in audit(g.audit_path) if x.get("tool") in TIER_DOORS] == []
    st = state.stages["fragile"]
    error = state.fragile_settings["error"]
    assert type(error) is str and error and (st.state, st.reason) == ("failed", f"{fragile.SETTINGS_UNREAD}: {error}")
    assert state.fragile == {"error": st.reason} and state.state == "partial"
    assert f"scan: warning: {error}" in capsys.readouterr().err


def test_a0_a_sources_build_that_raises_reaches_nothing_and_is_recorded(tmp_path, monkeypatch, on, capsys):
    """Lane r1 sfh MINOR-2 through the real CLI: a slow-deep site whose tier sources cannot be built gives the guard
    none (fail closed), says so on stderr, records it in run.json fragile_settings and the SETTINGS audit line, and the
    stage is failed with that why (the run partial), never a quiet "done"."""
    from scanengine import cli

    def broken(**_kw):
        raise RuntimeError("sources bug")
    monkeypatch.setattr(cli, "TierSources", broken)
    rc, g, state, got, escaped = cli_run(tmp_path, monkeypatch, on, f"fragile_mode: {SLOW}\n", failed=("fragile",))
    assert escaped == [] and g.tier_sources is None and g.runs == [] and got == {ip: NONE for ip in TIERED}
    why = cli.SOURCES_UNBUILT.format(kind="RuntimeError")
    assert state.fragile_settings["tier_sources_error"] == why and state.fragile_settings["mode"] == SLOW
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("failed", f"{fragile.NO_PLAN_BUILD}: {why}") and state.state == "partial"
    settings = [x for x in audit(g.audit_path) if x.get("result") == "SETTINGS"]
    assert [x.get("tier_sources_error") for x in settings] == [why] and settings[0]["tier_sources"] is False
    assert f"scan: warning: {why}" in capsys.readouterr().err


def test_a0_the_harness_sees_a_call_when_the_site_says_slow_deep(tmp_path, monkeypatch, on):
    """Not vacuous: the same CLI harness on a slow-deep site gives the guard tier sources, and with the tiers ON light
    reads reach the world's fragile addresses (and its audit has lightread lines); with the tiers OFF nothing does."""
    rc, g, state, got_on, escaped = cli_run(tmp_path / "on", monkeypatch, on, f"fragile_mode: {SLOW}\n")
    assert rc == 0 and escaped == [] and type(g.tier_sources) is TierSources and g.tier_sources.mode == SLOW
    assert state.stages["fragile"].state == "done", state.stages["fragile"]
    assert any(c["reads"] for c in got_on.values())
    assert [x for x in audit(g.audit_path) if x.get("tool") == guard_mod.LIGHTREAD]
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    rc, g_off, _, got_off, escaped = cli_run(tmp_path / "off", monkeypatch, on, f"fragile_mode: {SLOW}\n")
    assert rc == 0 and escaped == [] and g_off.runs == [] and got_off == {ip: NONE for ip in TIERED}


def test_a0_a_leave_alone_tier_sources_built_directly_leaves_every_device_alone(tmp_path, on):
    """MUST-3 (ii), the second wall (guard MODE_CAP): TierSources built by hand with mode leave-alone (the CLI never
    builds one) caps every device of the plan to leave_alone, and nothing reaches any of them."""
    g = world_guard(tmp_path, mode=ALONE)
    state = run_pipeline(tmp_path, g)
    plan = plan_of(state)
    assert set(plan) == set(TIERED) and all(d["tier"] == tiers.LEAVE_ALONE for d in plan.values())
    lines = audit(g.audit_path)
    assert contact(on, g, lines, TIERED) == {ip: NONE for ip in TIERED} and g.runs == [] and on["escaped"] == []
    assert [x for x in lines if x.get("tool") in TIER_DOORS - {guard_mod.TIERNUCLEI}] == []
