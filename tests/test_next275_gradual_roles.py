"""NEXT 275 (Swayam 30 Nov "Yes, right after layout"; spec /data/agentic/briefs/next275/SPEC-4315224d-APPROVED.md, frozen at
sha256 4315224dd1ef, with the pen's rulings): while a scan runs, a device no role rule named yet moves into a "Likely ..." group once
the scan holds a clue, as each stage ends; the final analyse step stays the record. A pure pass over the stage files already
written (feedview's live build): no packets, no engine stage touched. Ruling B: nothing before the ports hand-off's fragile
judgement, and no maker-only guess on a fragile device. Hints freeze under a Stop. A role-rule hint uses the final group's words.
The LAN view gets nothing new (pinned). The record follows ruling B too (likely_roles.assign(..., judged=)).
RED numbers are the spec's (§6's node REDs and RED 11/15's node halves in test_next275_gradual_roles_node.py). Synthetic
addresses (RFC 5737) and MACs only."""
import ast
import copy
import hashlib
import json
import re
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import FileMemo, lan_view, snapshot
from app.manager import STOP_MARKER, ScanManager
from helpers import FakeGuard, make_ctx, make_scope, plant_run
from scanengine import likely_roles, rules
from scanengine.analyse import analyse
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.scope import Scope
from scanengine.stages import StageResult

REPO = Path(__file__).resolve().parents[1]
CONFIG = REPO / "config"
RUN = "20261130_200000"
STARTED = "2026-11-30T20:00:00+05:30"
STD = ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse")
NO_SMB = ("discover", "ports", "versions", "vulns", "analyse")
DONE = ("done", "partial")
OUI = {"001B21": "Intel Corporate", "F01898": "Apple, Inc.", "000585": "Juniper Networks",
       "BCAD28": "Hangzhou Hikvision Digital Technology Co.,Ltd."}
JUDGED = {}                                     # an empty auto_fragile map is a judgement: nobody fragile


def stamp(sec):
    return (datetime.fromisoformat(STARTED) + timedelta(seconds=sec)).isoformat()


def end_of(order, name):
    return float(10 * order.index(name) + 10)


@pytest.fixture(autouse=True)
def oui(monkeypatch):
    monkeypatch.setattr(feedview, "_oui_table", lambda: OUI)


# -- devices as inventory.build gives them (every key present) ----------------------------------------------------------------------

def dev(ip, vendor="", macs=(), ports=(), fragile=False, **kw):
    d = {"id": ip, "ips": [ip], "macs": list(macs), "vendor": vendor, "os_family_guess": None,
         "names": {"netbios": None, "rdp": None, "tls": []},
         "ports": [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": []} for p in ports],
         "smb_signing": None, "smb": None, "wazuh": None, "wazuh_checked": False, "previous_agents": [], "web": [],
         "web_carried": {}, "http": [], "cdn": None, "cdn_names": [], "tls_issues": [], "ssh": [], "fragile": fragile,
         "hypervisor": None, "role": None, "evidence": []}
    d.update(kw)
    return d


def tables():
    table, errors = likely_roles.load(CONFIG / "likely-roles.yml")
    assert errors == []
    return table, rules.load_layers(CONFIG / "rules.yml", None).roles


def prov(devices, done, judged=True, smb_in_run=True, role_rules="product"):
    table, roles = tables()
    return likely_roles.provisional(devices, done=set(done), fragile_judged=judged, rules=table,
                                    role_rules=roles if role_rules == "product" else role_rules, smb_in_run=smb_in_run)


# -- a live run on disk, stage by stage ---------------------------------------------------------------------------------------------

# ip -> mac, open ports, versions rows (None: the bare ports), smb record (nxc's shape) or None
HOSTS = {
    "192.0.2.21": ("00:1b:21:00:00:21", [135, 139], None, None),            # Intel, RPC without 445: windows-rpc (port rule)
    # NEXT 332: 62078 with 7000 (read by no rule alone) is not the iOS shape, so it stays the likely port-rule label here
    "192.0.2.22": ("f0:18:98:00:00:22", [62078, 7000], None, None),         # Apple phone: apple-mobile (port rule)
    "192.0.2.23": ("00:05:85:00:00:23", [], None, None),                    # Juniper, no port: network-gear (maker-only)
    "192.0.2.24": ("00:1b:21:00:00:24", [22], [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH",
                                               "version": "9.6", "cpes": []}], None),   # Intel + 22: pc-nic, then role linux
    "192.0.2.25": ("00:1b:21:00:00:25", [445], None, {"name": "WS25", "os": "Windows 10 Pro 19045", "dc": False}),
    "192.0.2.26": ("00:00:5e:00:53:26", [], None, None),                    # nothing to go on
}


def files(hosts, upto):
    """The stage files of the stages in `upto` (a file is written only by its own stage)."""
    out = {}
    if "discover" in upto:
        out["hosts.json"] = [{"ip": ip, "mac": h[0], "seen_by": "arp"} for ip, h in hosts.items()]
    if "ports" in upto:
        out["ports.json"] = {ip: [{"port": p, "proto": "tcp", "state": "open"} for p in h[1]] for ip, h in hosts.items()}
    if "versions" in upto:
        out["versions.json"] = {ip: {"ports": h[2] or [{"port": p, "proto": "tcp"} for p in h[1]], "hostscripts": {}}
                                for ip, h in hosts.items()}
    if "smb" in upto:
        out["smb.json"] = {ip: h[3] for ip, h in hosts.items() if h[3] is not None}
    return out


def plant(root, states, *, hosts=HOSTS, order=STD, auto=JUDGED, ports=None, extra_files=None, finished=None):
    """The run under `root` with each stage of `order` in `states[name]` (absent: queued), its files those of the stages done
    plus `extra_files`. `auto` is run.json's auto_fragile (None: absent); with a mapping and ports done the count is recorded as
    the hand-off does. `ports` merges into ports' entry; `finished` maps a stage to its own end stamp. Re-planting the same root
    rewrites run.json and the files."""
    site_dir = Path(root) / "runs" / ui_fixture.SITE
    if not (Path(root) / "sites").exists():
        ui_fixture.make_site(Path(root))
    run_dir = site_dir / RUN
    if not run_dir.exists():
        plant_run(site_dir, RUN, state="running", profile="standard", started=STARTED, finished=None,
                  engagement=ui_fixture.EID)
    stages = {}
    for i, name in enumerate(order):
        st = states.get(name, "queued")
        e = {"state": st, "reason": None, "started": None, "finished": None, "progress": None, "counts": {}}
        if st != "queued":
            e["started"] = stamp(10 * i)
        if st not in ("queued", "running"):
            e["finished"] = stamp(10 * i + 10)
        if finished and name in finished:
            e["finished"] = finished[name]
        stages[name] = e
    if isinstance(auto, dict) and states.get("ports") in DONE:
        stages["ports"]["counts"] = {"auto_fragile_count": len(auto)}
    if ports:
        stages["ports"].update(ports)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"] = stages
    raw.pop("auto_fragile", None)
    if auto is not None:
        raw["auto_fragile"] = auto
    (run_dir / "run.json").write_text(json.dumps(raw, indent=1))
    body = {**files(hosts, [n for n in order if states.get(n) in DONE]), **(extra_files or {})}
    for name in ("hosts.json", "ports.json", "versions.json", "smb.json", "wazuh_agents.json", "inventory.json"):
        if name not in body and (run_dir / name).exists():
            (run_dir / name).unlink()
    for name, content in body.items():
        (run_dir / name).write_text(json.dumps(content))
    return run_dir


def status_of(run_dir, **over):
    return {**ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name), "state": "running", "running": True,
            **over}


def snap(root, run_dir, *, lan=False, memo=None, stop_held=False, status=None):
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status or status_of(run_dir),
                    memo=memo if memo is not None else FileMemo(), lan=lan, sites_root=Path(root) / "sites", stop_held=stop_held)


def fixture_snap(run_dir, *, state=None, stop_held=False):
    status = ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name)
    if state is not None:
        status = {**status, "state": state, "running": True}
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=FileMemo(),
                    sites_root=run_dir.parents[2] / "sites", stop_held=stop_held)


def hints(s):
    return [e for e in s["events"] if e["type"] == "update" and e.get("what") == "role_hint"]


def last_hint(s):
    out = {}
    for e in hints(s):
        out[e["id"]] = e["patch"]["role_likely"]
    return out


def labels(s):
    return {i: (h["rule"], h["label"]) for i, h in last_hint(s).items()}


def upto(name, order=STD, last="running"):
    """Every stage before `name` done and `name` in `last`."""
    i = order.index(name)
    return {**{n: "done" for n in order[:i]}, name: last}


# == engine, pure ===================================================================================================================

def test_red1_the_ports_tier_is_the_270_table_first_match():
    devs = [dev("192.0.2.21", "Intel Corporate", ["00:1b:21:00:00:21"], [135, 139]),
            dev("192.0.2.22", "Apple, Inc.", ["f0:18:98:00:00:22"], [62078, 7000]),     # NEXT 332: not the iOS shape
            dev("192.0.2.23", "Juniper Networks", ["00:05:85:00:00:23"]),
            dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22]),
            dev("192.0.2.27", "Apple, Inc.", ["f0:18:98:00:00:27"], [5000, 7000]),
            dev("192.0.2.28", "", ["da:00:00:00:00:28"], [49152]),
            dev("192.0.2.26", "", ["00:00:5e:00:53:26"])]
    want = copy.deepcopy(devs)
    likely_roles.assign(want, tables()[0], judged=True)
    got = prov(devs, {"discover", "ports"})
    assert {i: h and {k: h[k] for k in ("rule", "label", "why", "source")} for i, h in got.items()} == \
        {d["id"]: d.get("role_likely") for d in want}
    assert all(h["stage"] == "ports" for h in got.values() if h)
    assert sum(1 for h in got.values() if h) == 6


def test_red2_ruling_b_nothing_before_the_judgement_and_no_maker_guess_on_a_fragile_device():
    devs = [dev("192.0.2.23", "Juniper Networks", ["00:05:85:00:00:23"]),
            dev("192.0.2.21", "Intel Corporate", ["00:1b:21:00:00:21"], [80], fragile=True),          # site-listed or auto
            dev("192.0.2.22", "Apple, Inc.", ["f0:18:98:00:00:22"], [62078, 7000], fragile=True)]
    assert not any(prov(devs, {"discover"}, judged=False).values())
    assert not any(prov(devs, {"discover", "ports"}, judged=False).values())       # port rules included
    assert not any(prov(devs, {"discover", "ports", "versions", "smb"}, judged=False).values())
    for done in ({"discover", "ports"}, {"discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh"}):
        got = prov(devs, done)
        assert got["192.0.2.23"]["rule"] == "network-gear"
        assert got["192.0.2.21"] is None                                            # maker-only on a fragile device: never
        assert got["192.0.2.22"]["rule"] == "apple-mobile"                          # a port rule still labels it (270 S4)


def test_red3_the_strip_sets_empty_values_never_deletes_and_leaves_the_device_alone():
    d = dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22, 445], names={"netbios": "VAULT1", "rdp": "R", "tls": ["t"]},
            smb={"dc": True, "os": "Windows Server 2019"}, smb_signing="required", http=[{"port": 80}], web=["x"],
            tls_issues=[{"id": "a"}], ssh=[{"fail": ["x"]}], wazuh={"os": "Windows Server 2022"}, wazuh_checked=True,
            previous_agents=[{"id": "1"}])
    d["ports"][0].update(service="ssh", product="OpenSSH", version="9.6", cpes=["cpe:/a:openbsd:openssh:9.6"], unconfirmed=True)
    before = copy.deepcopy(d)
    s = likely_roles.strip(d, {"discover", "ports"})
    assert d == before and set(s) == set(d)
    assert s["ports"][0] == {"port": 22, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [], "unconfirmed": True}
    assert s["names"] == {"netbios": None, "rdp": None, "tls": []}
    assert (s["smb"], s["smb_signing"], s["http"], s["web"], s["tls_issues"], s["ssh"]) == (None, None, [], [], [], [])
    assert (s["wazuh"], s["wazuh_checked"], s["previous_agents"]) == (None, False, [])
    assert likely_roles.strip(d, set())["ports"] == []
    v = likely_roles.strip(d, {"discover", "ports", "versions"})
    assert v["names"] == {"netbios": None, "rdp": "R", "tls": ["t"]}                  # pen (b): netbios waits for smb too
    assert v["ports"][0]["product"] == "OpenSSH"
    assert likely_roles.strip(d, {"discover", "ports", "versions", "smb"})["names"]["netbios"] == "VAULT1"


def test_red3_fields_of_a_stage_not_done_give_no_hint():
    win = dev("192.0.2.25", "Intel Corporate", ["00:1b:21:00:00:25"], [445], smb={"dc": True, "os": "Windows Server 2019"},
              wazuh={"os": "Windows Server 2022"}, wazuh_checked=True)
    upto_v = {"discover", "ports", "versions"}
    assert prov([win], upto_v)["192.0.2.25"]["rule"] == "pc-nic"                       # smb running: no dc, no windows word
    assert prov([win], upto_v | {"smb"})["192.0.2.25"]["rule"] == "role:domain-controller"
    named = dev("192.0.2.29", "Intel Corporate", ["00:1b:21:00:00:29"], [445], names={"netbios": "VAULT01", "rdp": None, "tls": []},
                smb={"dc": False, "os": "Windows 10 Pro"})
    assert prov([named], upto_v)["192.0.2.29"]["rule"] == "pc-nic"                     # the nxc name while smb runs: no hint
    got = prov([named], upto_v | {"smb"})["192.0.2.29"]
    assert (got["rule"], got["label"]) == ("role:pam-vault", "Server")
    linux = dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])
    assert prov([linux], {"discover", "ports"})["192.0.2.24"]["rule"] == "pc-nic"      # versions not done: no role rule yet


def test_red4_a_role_rule_gives_a_hint_in_the_final_groups_words_and_never_the_role():
    d = dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])
    got = prov([d], {"discover", "ports", "versions"})["192.0.2.24"]
    assert got == {"rule": "role:linux", "label": "Server", "stage": "versions", "source": "rules.yml roles: linux",
                   "why": "a linux role rule matched what the scan has read so far; the scan's last step confirms or changes it"}
    assert d["role"] is None and "role" not in got


def test_red4_a_maker_only_role_rule_skips_a_fragile_device_and_labels_a_probed_one():
    cam = dev("192.0.2.30", "Hangzhou Hikvision Digital Technology Co.,Ltd.", ["bc:ad:28:00:00:30"], [80], fragile=True)
    done = {"discover", "ports", "versions", "smb"}
    assert prov([cam], done)["192.0.2.30"] is None
    ok = prov([{**cam, "fragile": False}], done)["192.0.2.30"]
    assert (ok["rule"], ok["label"]) == ("role:camera", "Printer or camera")          # review I3: the control
    rtsp = [{"port": 554, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": []}]
    assert prov([{**cam, "ports": rtsp}], done)["192.0.2.30"]["rule"] == "role:camera"   # a port role still labels a fragile one


def test_red4_an_unlisted_site_role_gives_no_class_hint_and_falls_through():
    product = rules.load_layers(CONFIG / "rules.yml", None).roles
    kiosk = type(product[0])(role="kiosk", when={"ports_any": [22]})
    d = dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])
    got = prov([d], {"discover", "ports", "versions"}, role_rules=[kiosk, *product])["192.0.2.24"]
    assert got["rule"] == "pc-nic"
    assert likely_roles.class_word("kiosk", d) is None


def test_a_ruleset_that_will_not_load_gives_no_t3_and_the_t2_hint_stays():
    d = dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])
    assert prov([d], {"discover", "ports", "versions"}, role_rules=None)["192.0.2.24"]["rule"] == "pc-nic"


@pytest.mark.parametrize("d", [
    dev("192.0.2.40", "", []),                                                        # routed: no MAC, no maker
    dev("192.0.2.41", "", ["00:11:22:33:44:41"]),                                     # no OUI table: no vendor
    dev("192.0.2.42", "Opportunity Systems", ["00:11:22:33:44:42"]),                  # a maker in no rule
    dev("192.0.2.43", "Shenzhen Example Electronics", ["00:11:22:33:44:43"], [8080]),
], ids=["routed", "no-oui", "unlisted-maker", "unlisted-with-port"])
def test_red5_unknown_network_too_little_gives_no_hint(d):
    assert prov([d], {"discover", "ports"}) == {d["id"]: None}
    assert prov([d], {"discover", "ports", "versions", "smb"}) == {d["id"]: None}


def _timed(devs, table, roles):
    t0 = time.thread_time()                       # the pass's own CPU: a loaded VM or xdist neighbours do not count
    likely_roles.timeline(devs, ready=STD[:-2], fragile_judged=True, rules=table, role_rules=roles)
    return time.thread_time() - t0


# A fixed regex + allocation loop, a same-thread yardstick for the test below (NEXT 638): an absolute thread-CPU cap
# flaked at load ~30 (0.599 s over 0.101 s quiet, suite 7 Dec) because an oversubscribed VM inflates even thread time
# (cache/TLB pressure, more cycles per operation). This loop does the same kind of work (regex over strings, list/dict
# churn, a working set larger than L2), so the same load inflates both and the RATIO stays usable, while a 10x slower
# pass body raises the ratio 10x without moving the yardstick.
_REF_WORDS = ([f"HOST-{i}-windows-server-2019-{i * 7 % 1000}" for i in range(2000)]
              + ["DC01", "WS-7", "Windows Server 2019 Standard", "Hikvision", "printer", "linux server"] * 1800)
_REF_PATTERNS = tuple(re.compile(p) for p in
                      (r"^dc\d+$", r"win(?:dows)?", r"server", r"linux", r"cam|hikvision", r"^ws-?\d+$"))


def _reference_cpu(rounds=5):
    """The yardstick's own cheapest thread CPU over `rounds` runs: never an input of the code under test."""
    best = None
    for _ in range(rounds):
        t0 = time.thread_time()
        hits = []
        for word in _REF_WORDS:
            for pattern in _REF_PATTERNS:
                match = pattern.search(word)
                if match:
                    hits.append((word, match.start()))
        tally = {}
        for i, (word, _) in enumerate(hits):
            key = word[-4:]
            tally[key] = tally.get(key, 0) + i
        spent = time.thread_time() - t0
        best = spent if best is None else min(best, spent)
    return best


def _count_matches(monkeypatch, devs, table, roles):
    """The rule matches one feed pass makes (likely-table + rules.yml roles): the work, not the machine's speed."""
    n = [0]
    lm, rm = likely_roles.matches, rules.matches
    monkeypatch.setattr(likely_roles, "matches", lambda *a: n.__setitem__(0, n[0] + 1) or lm(*a))
    monkeypatch.setattr(rules, "matches", lambda *a, **k: n.__setitem__(0, n[0] + 1) or rm(*a, **k))
    likely_roles.timeline(devs, ready=STD[:-2], fragile_judged=True, rules=table, role_rules=roles)
    monkeypatch.setattr(likely_roles, "matches", lm)
    monkeypatch.setattr(rules, "matches", rm)
    return n[0]


def test_red12_the_pass_is_fast_on_a_big_network(monkeypatch):
    """The pass the feed runs (timeline, every tier stage done) over 512 devices. Spec §4 timed one recompute (~17 ms, 25 ms
    cap); the feed's pass is one recompute per done stage, ruled by the pen 30 Nov (review 2365e647 SHOULD-2). It runs only when
    a stage finishes or the build changes (a memo hit costs one compare), on the console's request thread, never in the scan,
    so scan time is unchanged. The tables load once per change of their files (FileMemo.role_tables).
    NEXT 313 (1 Dec): the old 75 ms thread-CPU cap flaked (0.123 s beside a parallel suite on main 306754d4; ~35 ms quiet):
    thread CPU still moves with cache and frequency contention. As in the varied-devices test below, the cap is now on the
    work: at most 2700 rule matches (2052 measured 1 Dec, 2396 with NEXT 315's second network-device rule; ~1.12x), which catches an algorithmic loss (a re-scan per stage, a
    lost unchanged-stage skip). Time keeps a loose guard: an untimed warm-up pass, then best of 5 under 0.25 s CPU (~7x quiet,
    ~2x the worst read under load), which still catches a gross constant-factor loss."""
    devs = [dev(f"{net}.{i}", "Intel Corporate", [f"00:1b:21:00:{n:02x}:{i:02x}"], [135] if i % 3 else [22])
            for n, net in enumerate(("192.0.2", "198.51.100")) for i in range(256)]
    table, roles = tables()
    matched = _count_matches(monkeypatch, devs, table, roles)     # also the warm-up pass (caches, compiled patterns)
    assert matched <= 2700, matched
    best = min(_timed(devs, table, roles) for _ in range(5))
    assert best < 0.25, best


def test_red12_the_tables_load_once_per_change_of_their_files(tmp_path, monkeypatch):
    calls = []
    real = rules.load_layers
    monkeypatch.setattr(rules, "load_layers", lambda *a, **k: calls.append(1) or real(*a, **k))
    memo = FileMemo()
    for name in ("versions", "smb", "web"):
        assert hints(snap(tmp_path, plant(tmp_path, upto(name)), memo=memo))
    assert len(calls) == 1
    own = tmp_path / "sites" / ui_fixture.SITE / "rules.yml"
    own.write_text("roles: []\n")                                                  # the site's rules change: loaded again
    snap(tmp_path, plant(tmp_path, upto("tls")), memo=memo)
    assert len(calls) == 2


def test_red13_the_pass_imports_no_tool_guard_scope_or_stage_code():
    tree = ast.parse((REPO / "scanengine" / "likely_roles.py").read_text())
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {f"{n.module}.{a.name}" if n.module else a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
              for a in n.names}
    # NEXT 300 (review 6c31d070 B1): stdlib ipaddress, to test an address against the site's fragile networks passed in
    assert names <= {"re", "ipaddress", "dataclasses.dataclass", "pathlib.Path", "yaml", "scanengine.rules",
                     "__future__.annotations"}, names


def test_red15_the_python_class_words_are_feed_js_ones():
    js = (REPO / "app" / "static" / "ui" / "feed.js").read_text()
    for role, os_, want in [("linux", "", "Server"), ("windows", "Windows 11 Pro", "Endpoint"),
                            ("windows", "Windows Server 2022", "Server"), ("printer", "", "Printer or camera"),
                            ("camera", "", "Printer or camera"), ("switch", "", "Network device"),
                            ("domain-controller", "", "Server"),
                            # NEXT 497: 19041 is a real Windows 10 build with no Server name: a client, not a shared build;
                            # the shared-build word is the neutral "Windows" (a real asset class), pinned below
                            ("windows", "Windows 10 Pro 19041", "Endpoint"),
                            ("windows", "Windows 10 / Server 2019 Build 17763", "Windows"),
                            ("kiosk", "", None)]:
        assert likely_roles.hint_class_word(role, os_) == want, role
        assert want is None or f"one: '{want}'" in js


# == RED 20: the fragile judgement ==================================================================================================

def judged_run(**over):
    run = {"stages": {"ports": {"state": "done", "reason": None, "counts": {"auto_fragile_count": 0}}}, "auto_fragile": {}}
    for k, v in over.items():
        if k in ("state", "reason", "counts"):
            run["stages"]["ports"][k] = v
        else:
            run[k] = v
    return run


@pytest.mark.parametrize("run, want", [
    (judged_run(), True),
    (judged_run(auto_fragile={"192.0.2.9": {"signature": "printer-ports"}}, counts={"auto_fragile_count": 1}), True),
    (judged_run(state="partial", reason="one group failed"), True),
    (judged_run(auto_fragile=None), False),
    (judged_run(auto_fragile=[]), False),
    (judged_run(counts={}), False),
    (judged_run(counts={"auto_fragile_count": "0"}), False),
    (judged_run(counts={"auto_fragile_count": True}), False),
    (judged_run(counts=[]), False),
    (judged_run(state="running"), False),
    (judged_run(state="stopped"), False),
    (judged_run(state="failed"), False),
    (judged_run(reason=7), False),
    (judged_run(state="partial", reason="auto-fragile hand-off failed (TypeError: x); no probe stage after ports runs"), False),
    ({"stages": {}, "auto_fragile": {}}, False),
    ({}, False), (None, False), ([], False),
])
def test_red20_fragile_judged(run, want):
    assert likely_roles.fragile_judged(run) is want


def test_red20_live_partial_ports_judged_gives_t2_and_the_failure_reason_gives_none(tmp_path):
    run_dir = plant(tmp_path, upto("versions") | {"ports": "partial"}, ports={"reason": "one group failed"})
    assert labels(snap(tmp_path, run_dir))["192.0.2.21"] == ("windows-rpc", "Windows computer")
    run_dir = plant(tmp_path, upto("versions") | {"ports": "partial"},
                    ports={"reason": "auto-fragile hand-off failed (ValueError: x); no probe stage after ports runs (versions)"})
    assert hints(snap(tmp_path, run_dir)) == []


def test_red20_t3_is_ready_on_versions_partial(tmp_path):
    run_dir = plant(tmp_path, upto("smb") | {"versions": "partial"})
    assert labels(snap(tmp_path, run_dir))["192.0.2.24"] == ("role:linux", "Server")


def test_red20_one_read_the_status_dict_never_the_file(tmp_path):
    run_dir = plant(tmp_path, upto("versions"))
    status = status_of(run_dir)
    assert "auto_fragile" in status and hints(snap(tmp_path, run_dir, status=status))
    status.pop("auto_fragile")
    assert hints(snap(tmp_path, run_dir, status=status)) == []                # run.json on disk still has one


# == the record (REDs 21-24, and 20's hand-off failure points through run_pipeline) =================================================

NIC, JUNIPER, PHONE, RPC, PRINTER = "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.12"
PIPE_HOSTS = {NIC: ("00:1b:21:00:00:02", []), JUNIPER: ("00:05:85:00:00:03", []), PHONE: ("f0:18:98:00:00:04", [62078, 7000]),
              RPC: ("00:1b:21:00:00:05", [135]), PRINTER: ("00:1b:21:00:00:12", [9100])}


def _port(n):
    return {"port": n, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [], "scripts": {}, "cert_sha1": None}


def _write_stage_files(run):
    (run / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": m, "seen_by": "arp"} for ip, (m, _) in PIPE_HOSTS.items()]))
    (run / "ports.json").write_text(json.dumps({ip: [_port(p) for p in ps] for ip, (_, ps) in PIPE_HOSTS.items()}))


def _pipeline_run(tmp_path, monkeypatch, *, fail=None, ports_state="done"):
    run = tmp_path / RUN
    run.mkdir()
    for name in ("rules.yml", "cdn.yml", "likely-roles.yml"):
        (run / name).write_text((CONFIG / name).read_text())

    def ports_stage(ctx):
        _write_stage_files(ctx.run_dir)
        return StageResult(ports_state, counts={"hosts": len(PIPE_HOSTS)},
                           reason="stopped by user" if ports_state == "stopped" else None)
    boom = lambda *a, **k: (_ for _ in ()).throw(ValueError("boom"))          # noqa: E731
    if fail == "with_auto_fragile":
        monkeypatch.setattr(Scope, "with_auto_fragile", boom)
    elif fail == "widen_scope":
        monkeypatch.setattr(FakeGuard, "widen_scope", boom)
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": len(PIPE_HOSTS)}), "ports": ports_stage}
    reg |= {n: (lambda ctx: StageResult("done")) for n in ("versions", "smb", "web", "tls", "ssh", "wazuh")}
    stages = ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "analyse")
    state = RunState(id=run.name, range="192.0.2.0/27", profile="standard", started=STARTED, scanner_ip="192.0.2.6",
                     privileged=False, stages={s: StageState() for s in stages})
    guard = FakeGuard(run)
    run_pipeline(state, make_ctx(run, guard, target_range="192.0.2.0/27"), OUI, reg)
    return run


def _record(run):
    return {d["id"]: d for d in json.loads((run / "inventory.json").read_text())}


@pytest.mark.parametrize("point", ["with_auto_fragile", "widen_scope"])
def test_red20_22_both_hand_off_failure_points_leave_no_judgement_and_no_maker_label(tmp_path, monkeypatch, point):
    run = _pipeline_run(tmp_path, monkeypatch, fail=point)
    saved = json.loads((run / "run.json").read_text())
    assert "auto-fragile hand-off failed" in saved["stages"]["ports"]["reason"]
    assert likely_roles.fragile_judged(saved) is False
    inv = _record(run)
    assert "role_likely" not in inv[NIC] and "role_likely" not in inv[JUNIPER]        # maker-only: none
    assert inv[PHONE]["role_likely"]["rule"] == "apple-mobile"                        # port rules still label
    assert inv[RPC]["role_likely"]["rule"] == "windows-rpc"
    if point == "widen_scope":
        assert inv[PRINTER]["fragile"] is True                                        # the set reached ctx.scope; still no maker label


def test_red21_record_stopped_in_ports_gives_no_maker_only_label(tmp_path, monkeypatch):
    run = _pipeline_run(tmp_path, monkeypatch, ports_state="stopped")
    saved = json.loads((run / "run.json").read_text())
    assert saved["stages"]["ports"]["state"] == "stopped" and saved.get("auto_fragile") is None   # the pipeline's own run.json
    inv = _record(run)
    assert "role_likely" not in inv[NIC] and "role_likely" not in inv[JUNIPER]
    assert inv[PHONE]["role_likely"]["rule"] == "apple-mobile" and inv[RPC]["role_likely"]["rule"] == "windows-rpc"


def test_red21_record_stopped_in_ports_is_byte_identical_apart_from_role_likely(tmp_path):
    out = {}
    for with_table in (False, True):
        run = tmp_path / f"t{with_table}" / RUN
        run.mkdir(parents=True)
        cfg = tmp_path / f"cfg{with_table}"
        cfg.mkdir()
        for name in ("rules.yml", "cdn.yml", *(("likely-roles.yml",) if with_table else ())):
            (cfg / name).write_text((CONFIG / name).read_text())
        _write_stage_files(run)
        (run / "run.json").write_text(json.dumps({"stages": {"ports": {"state": "stopped", "reason": "stopped by user",
                                                                        "counts": {}}}}))
        analyse(run, cfg, make_scope(["192.0.2.0/27"]), OUI, "192.0.2.0/27", "standard")
        out[with_table] = {f: json.loads((run / f).read_text()) for f in ("inventory.json", "findings.json", "rule-stats.json")}
        out[with_table]["rule-stats.json"].pop("generated")
    labelled = {d["id"]: d.pop("role_likely")["rule"] for d in out[True]["inventory.json"] if "role_likely" in d}
    assert labelled == {PHONE: "apple-mobile", RPC: "windows-rpc"}
    assert json.dumps(out[True], sort_keys=True) == json.dumps(out[False], sort_keys=True)


def test_red21_a_judged_pipeline_run_keeps_its_maker_labels(tmp_path, monkeypatch):
    run = _pipeline_run(tmp_path, monkeypatch)
    assert likely_roles.fragile_judged(json.loads((run / "run.json").read_text())) is True
    inv = _record(run)
    assert inv[NIC]["role_likely"]["rule"] == "pc-nic"                                 # judged, not fragile: the maker label
    # NEXT 300 (pen 30 Nov): judged auto-fragile by network-maker, the network-gear rule's fragile_ok: named, still fragile
    assert inv[JUNIPER]["fragile"] is True and inv[JUNIPER]["role_likely"]["rule"] == "network-gear"
    assert inv[JUNIPER]["role"] == "unknown"
    assert inv[PRINTER]["fragile"] is True and inv[PRINTER]["role"] == "printer"


@pytest.mark.parametrize("judged, want", [
    (False, {PHONE: "apple-mobile", RPC: "windows-rpc"}),
    (True, {PHONE: "apple-mobile", RPC: "windows-rpc", NIC: "pc-nic", JUNIPER: "network-gear"}),
], ids=["pre-z02", "judged"])
def test_red23_rebuild_drops_maker_labels_of_a_pre_z02_run_and_keeps_a_judged_ones(tmp_path, judged, want):
    run = tmp_path / RUN
    run.mkdir()
    _write_stage_files(run)
    pre = {"stages": {"ports": {"state": "done", "reason": None, "counts": {}}}}         # before Z0.2: no count, no auto_fragile
    (run / "run.json").write_text(json.dumps(judged_run() if judged else pre))
    analyse(run, CONFIG, make_scope(["192.0.2.0/27"]), OUI, "192.0.2.0/27", "standard")
    assert {d["id"]: d["role_likely"]["rule"] for d in _record(run).values() if "role_likely" in d} == want


def test_red24_an_imported_run_gets_no_maker_only_label_and_port_rules_still_label(tmp_path):
    run = tmp_path / RUN
    run.mkdir()
    _write_stage_files(run)
    (run / "run.json").write_text(json.dumps({"state": "imported", "stages": {}}))      # as cmd_import writes it: no auto_fragile
    analyse(run, CONFIG, make_scope(["192.0.2.0/27"]), OUI, "192.0.2.0/27", "imported")
    assert {d["id"]: d["role_likely"]["rule"] for d in _record(run).values() if "role_likely" in d} == \
        {PHONE: "apple-mobile", RPC: "windows-rpc"}


def test_assign_requires_judged():
    with pytest.raises(TypeError):
        likely_roles.assign([], [])                                                  # review I4: no default


# == feedview =======================================================================================================================

def test_red6_two_polls_over_unchanged_files_are_byte_identical_and_a_torn_file_keeps_the_hints(tmp_path):
    run_dir = plant(tmp_path, upto("smb"))
    memo = FileMemo()
    a, b = snap(tmp_path, run_dir, memo=memo), snap(tmp_path, run_dir, memo=memo)
    c = snap(tmp_path, run_dir)
    assert hints(a) and json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True) == json.dumps(c, sort_keys=True)
    (run_dir / "ports.json").write_text('{"192.0.2.21": [{"port": 1')                  # half written
    assert hints(snap(tmp_path, run_dir, memo=memo)) == hints(a)


def test_red7_one_event_per_change_stamped_with_the_stage_end_and_no_withdrawal(tmp_path):
    s = snap(tmp_path, plant(tmp_path, upto("vulns")))                                # every scan stage done, smb included
    per = {}
    for e in hints(s):
        per.setdefault(e["id"], []).append(e)
        assert set(e) == {"t", "type", "id", "what", "port", "patch"} and e["port"] is None and set(e["patch"]) == {"role_likely"}
    for did, es in per.items():
        seq = [(e["patch"]["role_likely"]["rule"], e["patch"]["role_likely"]["label"]) for e in es]
        assert all(x != y for x, y in zip(seq, seq[1:])), (did, seq)
        assert all(e["patch"]["role_likely"] is not None for e in es)
        assert len(es) <= len(STD[1:8])                                              # NEW-1: never more than the done stages
    t = {did: [e["t"] for e in es] for did, es in per.items()}
    assert t["192.0.2.21"] == [end_of(STD, "ports")]                                  # T2 only: the same at T3 gives nothing
    assert t["192.0.2.24"] == [end_of(STD, "ports"), end_of(STD, "versions")]          # pc-nic, then role:linux
    assert [e["patch"]["role_likely"]["label"] for e in per["192.0.2.24"]] == ["PC, laptop or server", "Server"]
    assert t["192.0.2.25"] == [end_of(STD, "ports"), end_of(STD, "smb")]               # pen (a): the windows word waits for smb
    assert per["192.0.2.25"][1]["patch"]["role_likely"]["label"] == "Endpoint"
    assert "192.0.2.26" not in per


@pytest.mark.parametrize("smb_os, word", [("Windows Server 2019 Standard 17763", "Server"), ("Windows 10 Pro 19045", "Endpoint"),
                                           ("Windows 10 / Server 2019 Build 17763", "Windows")])   # NEXT 497: shared build
def test_red7_pen_a_the_windows_word_after_smb(tmp_path, smb_os, word):
    hosts = {"192.0.2.25": ("00:1b:21:00:00:25", [445], None, {"name": "H25", "os": smb_os, "dc": False})}
    assert labels(snap(tmp_path, plant(tmp_path, upto("smb"), hosts=hosts))) == {"192.0.2.25": ("pc-nic", "PC, laptop or server")}
    got = hints(snap(tmp_path, plant(tmp_path, upto("web"), hosts=hosts)))
    assert [(e["t"], e["patch"]["role_likely"]["label"]) for e in got] == \
        [(end_of(STD, "ports"), "PC, laptop or server"), (end_of(STD, "smb"), word)]


def test_red7_pen_a_a_profile_without_smb_gets_the_windows_word_at_versions(tmp_path):
    hosts = {"192.0.2.25": ("00:1b:21:00:00:25", [445], None, None)}
    got = hints(snap(tmp_path, plant(tmp_path, upto("vulns", NO_SMB), hosts=hosts, order=NO_SMB)))
    assert [(e["t"], e["patch"]["role_likely"]["label"]) for e in got] == \
        [(end_of(NO_SMB, "ports"), "PC, laptop or server"), (end_of(NO_SMB, "versions"), "Endpoint")]


def test_red7_a_label_that_changes_at_a_later_stage_emits_one_more_event(tmp_path):
    hosts = {"192.0.2.25": ("00:1b:21:00:00:25", [445], None, {"name": "H25", "os": "", "dc": False})}
    agents = {"wazuh_agents.json": [{"id": "025", "name": "H25", "ip": "192.0.2.25", "os": "Windows Server 2022",
                                     "status": "active"}]}
    before = hints(snap(tmp_path, plant(tmp_path, upto("wazuh"), hosts=hosts, extra_files=agents)))
    assert [e["patch"]["role_likely"]["label"] for e in before] == ["PC, laptop or server", "Endpoint"]   # RED 3: wazuh running
    got = hints(snap(tmp_path, plant(tmp_path, upto("vulns"), hosts=hosts, extra_files=agents)))
    assert [(e["t"], e["patch"]["role_likely"]["label"]) for e in got] == \
        [(end_of(STD, "ports"), "PC, laptop or server"), (end_of(STD, "smb"), "Endpoint"), (end_of(STD, "wazuh"), "Server")]


def test_red3_live_a_file_a_running_stage_wrote_is_never_read_early(tmp_path):
    base = labels(snap(tmp_path, plant(tmp_path, upto("versions"))))
    early = files(HOSTS, ["discover", "ports", "versions", "smb"])
    assert labels(snap(tmp_path, plant(tmp_path, upto("versions"), extra_files={"versions.json": early["versions.json"]}))) == base
    assert hints(snap(tmp_path, plant(tmp_path, upto("ports"), extra_files={"ports.json": early["ports.json"]}))) == []
    dc = {"192.0.2.25": ("00:1b:21:00:00:25", [445], None, {"name": "H25", "os": "Windows Server 2019", "dc": True})}
    got = labels(snap(tmp_path, plant(tmp_path, upto("smb"), hosts=dc, extra_files={"smb.json": files(dc, ["smb"])["smb.json"]})))
    assert got == {"192.0.2.25": ("pc-nic", "PC, laptop or server")}                  # no domain-controller hint while smb runs


def test_red3_live_a_site_role_on_smb_signing_while_smb_runs_raises_nothing(tmp_path):
    run_dir = plant(tmp_path, upto("smb"), extra_files={"smb.json": files(HOSTS, ["smb"])["smb.json"]})
    (tmp_path / "sites" / ui_fixture.SITE / "rules.yml").write_text(
        "roles:\n  - role: domain-controller\n    when: { smb_signing: required }\n")
    s = snap(tmp_path, run_dir)
    assert hints(s) and not any(h["rule"] == "role:domain-controller" for h in last_hint(s).values())


def test_red8_the_record_always_carries_role_likely_so_a_stale_hint_is_cleared(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    roles = [e for e in fixture_snap(run_dir)["events"] if e["type"] == "update" and e["what"] == "role"]
    assert roles and all("role_likely" in e["patch"] for e in roles)
    assert any(e["patch"]["role_likely"] is None for e in roles)


@pytest.mark.parametrize("kind", ["full", "stopped", "partial", "imported", "interrupted", "failed"])
def test_red9_pin_a_run_that_is_not_live_has_no_hint_events(tmp_path, kind):
    run_dir, _ = ui_fixture.plant(tmp_path, kind)
    s = fixture_snap(run_dir)
    assert hints(s) == []
    assert _base_sha(s, tmp_path) == BASE_SHA_9[kind]


# the analyst snapshot of each ui_fixture kind at the base (feat/ui-tonight 81f8b675, computed under this suite's conftest and the
# oui fixture: the vuln catalog the suite uses differs from the VM's), the tmp root written "<root>" and a role
# patch's `role_likely: None` (RED 8: the record now always carries it) taken out: byte-identical otherwise (review 2365e647 SHOULD-3)
# NEXT 496: the role patch's new `unknown_why` (the fixed reason) is dropped here too, so this pin keeps testing the rest;
# NEXT 466(a): recomputed on 3 Dec with the snapshot meta's new counts_not_shown (the pipeline view's hidden counts); nothing else moved.
# NEXT 513: recomputed on 4 Dec with the two new hidden vulns time-split keys; nothing else moved.
# NEXT 514 (merge step m1): recomputed on the merged tree with the four hidden scanner-load keys; nothing else moved.
# NEXT 467 (refresh onto main): recomputed again with the loopback-only `targets` / `targets_refused` keys (the run's
# target-name panel's data; [] for every ui_fixture kind, which plants no name targets); the LAN snapshot never builds them.
# Recompute here only with a change that deliberately moves the snapshot, and say which.
# NEXT 641b: recomputed with the two hidden estimate keys (estimate_first_s, estimate_revised); nothing else moved.
# NEXT 624c2: recomputed 7 Dec with the self_fix record; nothing else moved.
BASE_SHA_9 = {
    "full": "973342be9cf214a3e71591203dafaec02e6414ed89c11134d28b6b0c2f91f863",
    "stopped": "02b7b2e65471d21933eb95db2d8b1620f5ff1776048f5a4e8edac5bb9cc8505d",
    "partial": "f40fa46102fc3e4c5ab47668046195f6c8c2e7997030e3137e2e1f0f1099364f",
    "imported": "374fc5f0562cbae1b933b09ddbdf2f62280825f1ec1a6389e57bcf2b0923483b",
    "interrupted": "c4d2af1e504de7983f78b181ad79da58f99ddc4798f01a2181d614667ad6d8f2",
    "failed": "91e40ea63e894b648fcd9cd20c433bf138250c93a7722c4928c8a731dc6c881c",
}


def _base_sha(s, root):
    s = json.loads(json.dumps(s).replace(str(root), "<root>"))
    for e in s["events"]:
        if e.get("type") == "update" and e.get("what") == "role":
            # NEXT 395/406 (report/UI batch): the patch always carries gateway and brand, None on a device with neither
            for k in ("role_likely", "gateway", "brand"):
                if k in e["patch"] and e["patch"][k] is None:
                    del e["patch"][k]
            # NEXT 496: drop the fixed unknown reason, so the pin stays a pin of everything else
            if "unknown_why" in e["patch"]:
                del e["patch"]["unknown_why"]
            # NEXT 495c: the listener's seen hint is None on every run without a listener, dropped here the same way
            # MINOR-5: assert None before dropping, so a non-None hint would fail this pin
            assert e["patch"].get("seen") is None, "unexpected non-None seen in patch"
            if "seen" in e["patch"]:
                del e["patch"]["seen"]
    for e in s["events"]:
        if e.get("type") == "device":
            e["record"].pop("unknown_why", None)          # the device record's copy too
            # MINOR-5: assert None before dropping
            assert e["record"].get("seen") is None, "unexpected non-None seen in record"
            e["record"].pop("seen", None)                 # NEXT 495c: the record's copy of the hint too
    return hashlib.sha256(json.dumps(s, sort_keys=True).encode()).hexdigest()


def _no_hints(s):
    bare = copy.deepcopy(s)
    bare["events"] = [e for e in bare["events"] if e.get("what") != "role_hint"]
    return bare


def test_red10_lan_gets_no_hint_event_and_its_output_is_as_without_hints(tmp_path):
    run_dir = plant(tmp_path, upto("vulns"))
    s = snap(tmp_path, run_dir)
    assert hints(s)
    out = lan_view(s)
    assert not [e for e in out["events"] if e.get("what") == "role_hint"] and "role_likely" not in json.dumps(out)
    assert json.dumps(lan_view(_no_hints(s)), sort_keys=True) == json.dumps(out, sort_keys=True)
    assert hints(snap(tmp_path, run_dir, lan=True)) == []


def test_red10_pin_the_lan_lists():
    assert feedview.LAN_UPDATE_WHAT == ("ports", "services", "smb", "web", "tls", "ssh", "agent", "role")
    assert feedview.LAN_PATCH == ("role", "role_provisional", "unknown_why", "ports", "names", "smb", "smb_signing", "http", "web",
                                  "tls_issues", "ssh", "wazuh", "wazuh_checked")
    assert feedview.LAN_EVENTS["update"] == ("t", "type", "id", "what", "port", "patch")


def test_red10_pin_every_base_update_reaches_lan_as_before(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    s = fixture_snap(run_dir)
    whats = [e["what"] for e in s["events"] if e["type"] == "update"]
    assert whats and set(whats) <= set(feedview.LAN_UPDATE_WHAT)
    assert [e["what"] for e in lan_view(s)["events"] if e["type"] == "update"] == whats


def test_red10b_the_lan_filter_is_an_exact_allow_list(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    s = fixture_snap(run_dir)
    base = lan_view(s)
    dev_id = next(e["id"] for e in s["events"] if e["type"] == "update")
    odd = copy.deepcopy(s)
    for what in ("role_hint", "Role_hint", "role_hint ", 7, None, "zzz", " role", "ROLE"):
        odd["events"].append({"t": 1.0, "type": "update", "id": dev_id, "what": what, "port": None, "patch": {"role": "windows"}})
    odd["events"].append({"t": 1.0, "type": "update", "id": dev_id, "port": None, "patch": {"role": "windows"}})   # no what
    assert json.dumps(lan_view(odd), sort_keys=True) == json.dumps(base, sort_keys=True)
    assert {e["what"] for e in base["events"] if e["type"] == "update"} == {e["what"] for e in s["events"] if e["type"] == "update"}


def test_red12_a_memo_hit_does_not_run_the_pass(tmp_path, monkeypatch):
    calls = []
    real = likely_roles.timeline
    monkeypatch.setattr(likely_roles, "timeline", lambda *a, **k: calls.append(1) or real(*a, **k))
    run_dir = plant(tmp_path, upto("smb"))
    memo = FileMemo()
    first = snap(tmp_path, run_dir, memo=memo)
    for _ in range(5):
        assert hints(snap(tmp_path, run_dir, memo=memo)) == hints(first)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"]["smb"]["progress"] = {"done": 3, "total": 9}                       # a progress save: the same devices rebuilt
    (run_dir / "run.json").write_text(json.dumps(raw))
    assert hints(snap(tmp_path, run_dir, memo=memo)) == hints(first)
    assert len(calls) == 1
    plant(tmp_path, upto("web"))                                                    # a stage done: computed again
    snap(tmp_path, run_dir, memo=memo)
    assert len(calls) == 2


def test_versions_opens_t3_even_when_it_adds_no_field():
    d = dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])            # bare ports: the same view after versions
    table, roles = tables()
    got = likely_roles.timeline([d], ready=("discover", "ports", "versions", "smb", "web"), fragile_judged=True, rules=table,
                                role_rules=roles)
    assert [(st, h["rule"]) for st, h in got["192.0.2.24"]] == [("ports", "pc-nic"), ("versions", "role:linux")]


# == RED 14: the freeze =============================================================================================================

def _t2(tmp_path, memo):
    t2 = hints(snap(tmp_path, plant(tmp_path, upto("versions")), memo=memo))
    assert t2 and not any(e["patch"]["role_likely"]["rule"].startswith("role:") for e in t2)
    return t2


@pytest.mark.parametrize("case", ["stop_held", "marker", "stopped_by_user", "window_ended"])
def test_red14_a_to_d_f_g_no_new_hint_under_the_freeze_and_the_shown_ones_stay(tmp_path, case):
    memo = FileMemo()
    t2 = _t2(tmp_path, memo)
    if case in ("stop_held", "marker"):
        run_dir = plant(tmp_path, upto("smb"))                                        # versions done: T3 would come now
    else:
        run_dir = plant(tmp_path, upto("versions", last="stopped"))
        raw = json.loads((run_dir / "run.json").read_text())
        raw["stages"]["versions"]["reason"] = "stopped by user" if case == "stopped_by_user" else "authorised window ended"
        (run_dir / "run.json").write_text(json.dumps(raw))
    if case == "marker":
        (run_dir / STOP_MARKER).write_text('{"launched": true}')
    held = case == "stop_held"
    got = hints(snap(tmp_path, run_dir, memo=memo, stop_held=held))
    assert got == t2 and not any(e["patch"]["role_likely"]["rule"].startswith("role:") for e in got)
    assert hints(snap(tmp_path, run_dir, memo=FileMemo(), stop_held=held)) == []        # (f) a fresh memo: none
    assert hints(snap(tmp_path, run_dir, memo=memo, stop_held=held, lan=True)) == []    # (g)
    full = snap(tmp_path, run_dir, memo=memo, stop_held=held)
    assert json.dumps(lan_view(full), sort_keys=True) == json.dumps(lan_view(_no_hints(full)), sort_keys=True)


def test_red14_e_the_ports_race_under_a_stop_gives_none(tmp_path):
    run_dir = plant(tmp_path, upto("versions"))                                        # ports just done, hand-off ok
    assert hints(snap(tmp_path, run_dir, memo=FileMemo(), stop_held=True)) == []


def test_red14_h_under_255s_stop_out_a_held_role_gets_no_hint_and_no_role_patch(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"]["versions"] = {**raw["stages"]["versions"], "state": "stopped", "reason": "stopped by user",
                                 "counts": {"finished": []}}
    (run_dir / "run.json").write_text(json.dumps(raw))
    s = fixture_snap(run_dir, state="running", stop_held=True)
    assert hints(s) == []
    inv = {d["id"]: d for d in json.loads((run_dir / "inventory.json").read_text())}
    _, safe_roles = feedview._rules_without_products(run_dir.parents[2] / "sites", ui_fixture.SITE)
    held = {i for i, d in inv.items() if d.get("role") not in safe_roles}                 # 255's held roles (the firewall here)
    assert held and not held & {e["id"] for e in s["events"] if e["type"] == "update" and e["what"] == "role"}


# == R-1, R-2, R-4, R-5 =============================================================================================================

def test_red16_the_hint_memo_holds_one_entry_per_run_and_evicts_the_first_inserted(tmp_path):
    memo = FileMemo()
    run_dir = plant(tmp_path, upto("smb"))
    for _ in range(500):
        snap(tmp_path, run_dir, memo=memo)
    assert len(memo._hints) == 1
    for i in range(1, 5):
        memo.role_hints(tmp_path / f"other{i}", ("k",), [], lambda: [], frozen=False)
    assert run_dir not in memo._hints and len(memo._hints) == memo.live_entries
    memo = FileMemo()
    for i in range(4):
        memo.role_hints(tmp_path / f"r{i}", ("k",), [], lambda: [], frozen=False)
    memo.role_hints(tmp_path / "r0", ("k2",), [], lambda: [], frozen=False)        # a rewrite moves it to the back
    memo.role_hints(tmp_path / "r4", ("k",), [], lambda: [], frozen=False)
    assert tmp_path / "r0" in memo._hints and tmp_path / "r1" not in memo._hints


def test_red17_a_replayed_hint_for_a_device_the_build_no_longer_holds_is_not_emitted(tmp_path):
    memo = FileMemo()
    t2 = _t2(tmp_path, memo)
    assert "192.0.2.22" in {e["id"] for e in t2}
    fewer = {k: v for k, v in HOSTS.items() if k != "192.0.2.22"}
    s = snap(tmp_path, plant(tmp_path, upto("smb"), hosts=fewer), memo=memo, stop_held=True)
    assert {e["id"] for e in hints(s)} <= {e["id"] for e in s["events"] if e["type"] == "device"}
    assert hints(s) == [e for e in t2 if e["id"] != "192.0.2.22"]


def test_red18_a_done_stage_with_no_end_gives_no_tier_and_the_ports_stamp_stays(tmp_path):
    got = hints(snap(tmp_path, plant(tmp_path, upto("smb"), finished={"versions": None})))
    assert got and all(e["t"] == end_of(STD, "ports") for e in got)
    assert not any(e["patch"]["role_likely"]["rule"].startswith("role:") for e in got)
    assert hints(snap(tmp_path, plant(tmp_path, upto("versions"), finished={"ports": "not a date"}))) == []


def test_red19_analyse_done_while_the_run_is_live_gives_no_hint_and_the_record_speaks(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    s = fixture_snap(run_dir, state="running")
    assert hints(s) == []
    inv = {d["id"]: d for d in json.loads((run_dir / "inventory.json").read_text())}
    roles = [e for e in s["events"] if e["type"] == "update" and e["what"] == "role"]
    assert roles and all(e["patch"]["role"] == inv[e["id"]]["role"] for e in roles)


def test_red19_inventory_json_as_the_device_source_gives_no_hint(tmp_path):
    run_dir = plant(tmp_path, upto("vulns"))
    assert hints(snap(tmp_path, run_dir))
    (run_dir / "inventory.json").write_text(json.dumps([dev("192.0.2.21", "Intel Corporate", ["00:1b:21:00:00:21"], [135])]))
    assert hints(snap(tmp_path, run_dir)) == []


def test_a_pass_that_raises_never_fails_the_feed(tmp_path, monkeypatch):
    run_dir = plant(tmp_path, upto("smb"))
    memo = FileMemo()
    shown = hints(snap(tmp_path, run_dir, memo=memo))
    monkeypatch.setattr(likely_roles, "timeline", lambda *a, **k: 1 / 0)
    plant(tmp_path, upto("web"))
    s = snap(tmp_path, run_dir, memo=memo)
    assert hints(s) == shown and s["events"]
    assert hints(snap(tmp_path, run_dir)) == []


# == review 2365e647 fix round =====================================================================================================

def test_nit2_a_device_made_fragile_during_the_hold_loses_its_replayed_hint(tmp_path):
    memo = FileMemo()
    t2 = _t2(tmp_path, memo)
    assert "192.0.2.23" in {e["id"] for e in t2}                                   # Juniper: network-gear, maker-only
    run_dir = plant(tmp_path, upto("smb"), auto={"192.0.2.23": {"signature": "network-maker", "why": "a network maker"}})
    got = hints(snap(tmp_path, run_dir, memo=memo, stop_held=True))
    assert got == [e for e in t2 if e["id"] != "192.0.2.23"]


def test_nit2_the_judgement_gone_during_the_hold_gives_no_hint(tmp_path):
    memo = FileMemo()
    assert _t2(tmp_path, memo)
    run_dir = plant(tmp_path, upto("smb"), auto=None)                              # no auto_fragile: not judged (ruling B)
    assert hints(snap(tmp_path, run_dir, memo=memo, stop_held=True)) == []


def test_nit4_a_skipped_smb_stage_is_in_the_run_so_windows_waits_for_the_record(tmp_path):
    """Pen 30 Nov (review 2365e647 NIT-4): smb "skipped" (nxc unusable) counts as in the run: fails closed, T2 until the record."""
    states = {**upto("vulns"), "smb": "skipped"}
    got = last_hint(snap(tmp_path, plant(tmp_path, states)))
    assert got["192.0.2.25"]["stage"] == "ports" and not got["192.0.2.25"]["rule"].startswith("role:")


def test_nit1_the_server_word_folds_like_js():
    assert likely_roles.hint_class_word("windows", "\u017fERVER 2019") == "Endpoint"
    assert likely_roles.hint_class_word("windows", "Windows Server 2022") == "Server"


# == r3 (review 4dd79ada SHOULD-1, pen ruling (b) 30 Nov): the memo compares each device's stripped view ===========================

def _varied(n=512, seed=275):
    """Devices of every kind the rules read (ports, products, names, smb, wazuh, web, ssh, fragile), seeded: the realistic
    cost of the pass, which RED 12's bare devices understate (review 4dd79ada SHOULD-1)."""
    import random
    rnd = random.Random(seed)
    vendors = ["", "Intel Corporate", "Apple, Inc.", "Juniper Networks", "Hangzhou Hikvision Digital Technology Co.,Ltd.",
               "Cisco Systems", "HP", "Fortinet", "Ubiquiti", "Synology"]
    ports = [22, 23, 80, 443, 135, 139, 445, 3389, 88, 389, 636, 53, 161, 9100, 554, 62078, 5000, 8080, 25, 1433, 3306]
    prods = ["", "OpenSSH", "Microsoft Windows RPC", "Apache httpd", "nginx", "Microsoft IIS httpd", "Samba smbd", "Postfix smtpd"]
    oses = [None, "Windows 10 Pro", "Windows Server 2019 Standard", "Windows 11", "Unix"]
    out = []
    for i in range(n):
        ip = f"{('192.0.2', '198.51.100')[i // 256]}.{i % 256}"
        d = dev(ip, rnd.choice(vendors), [f"00:1b:21:00:{i // 256:02x}:{i % 256:02x}"] if rnd.random() < .8 else [],
                fragile=rnd.random() < .2)
        d["ports"] = [{"port": p, "proto": "tcp", "service": rnd.choice(["", "http", "ssh", "msrpc", "ldap"]),
                       "product": rnd.choice(prods), "version": "", "cpes": []} for p in rnd.sample(ports, rnd.randint(0, 5))]
        d["names"] = {"netbios": rnd.choice([None, "DC01", "WS-7"]), "rdp": rnd.choice([None, "HOST"]),
                      "tls": rnd.choice([[], ["mail.example.com"]])}
        d["smb"] = rnd.choice([None, {"os": rnd.choice(oses), "domain": "corp", "dc": rnd.random() < .3}])
        d["wazuh"] = rnd.choice([None, {"os": rnd.choice(oses)}])
        d["web"] = rnd.choice([[], ["tech-detect"]])
        d["ssh"] = rnd.choice([[], [{"x": 1}]])
        out.append(d)
    return out


def test_red12_varied_devices_the_feeds_pass_has_a_measured_cap(monkeypatch):
    """The feed's pass over 512 varied devices, every tier stage done (review 4dd79ada SHOULD-1, pen ruling (b) 30 Nov).
    Measured on the VM, 30 Nov: ~101 ms thread CPU quiet (load ~2), ~290 ms under the suite's xdist; 8899 rule matches
    (2899 likely-table, 6000 rules.yml roles). NEXT 494 r1 + r2 added likely rules (r1 reached 9983, r2's neutral AirTunes-header
    label adds about 159): the same seeded pass now makes 10142 matches (3042 likely-table) - at most one more per
    likely-table evaluation per new rule, never an extra pass. Time on a shared VM is not steady (a fixed reference loop read 46-127 ms
    quiet), so the cap is on the work: at most 11360 matches (~1.12x the new measured value, the same headroom as 10000
    over 8899). The count catches an algorithmic loss (the unchanged-stage skip, a re-scan per stage), not constant
    factors: r1 without the hit reuse made 9292 matches; the vendor patterns compiled once only show in time. That time
    is bounded against a same-thread yardstick (_reference_cpu), not an absolute cap (NEXT 638: the old 0.5 s cap flaked
    at load ~30, 0.599 s). Quiet on the merged base, 7 Dec: pass ~151 ms, yardstick ~17.5 ms, ratio
    ~8.6; the cap is 60x the yardstick (7x quiet), and an exactly 10x slower pass body makes the
    ratio ~82 and fails (checked 7 Dec). The pass runs only when a stage finishes or a done stage's
    data changes (r3: the memo compares stripped views), never for a stage still streaming its
    findings (test_r3_findings_of_a_stage_not_done_yet_do_not_rerun_the_pass)."""
    devs = _varied()
    table, roles = tables()
    n = [0]
    lm, rm = likely_roles.matches, rules.matches
    monkeypatch.setattr(likely_roles, "matches", lambda *a: n.__setitem__(0, n[0] + 1) or lm(*a))
    monkeypatch.setattr(rules, "matches", lambda *a, **k: n.__setitem__(0, n[0] + 1) or rm(*a, **k))
    likely_roles.timeline(devs, ready=STD[:-2], fragile_judged=True, rules=table, role_rules=roles)
    assert n[0] <= 11360, n[0]
    monkeypatch.setattr(likely_roles, "matches", lm)
    monkeypatch.setattr(rules, "matches", rm)
    best = min(_timed(devs, table, roles) for _ in range(5))
    reference = _reference_cpu()
    assert best <= 60 * reference, (best, reference)        # NEXT 638: load-normalised, still catches a 10x slower body
    # an absolute ceiling on a returned pass; not a hang backstop (a hang never returns to this assert)
    assert best < 3.0, best


def test_r3_findings_of_a_stage_not_done_yet_do_not_rerun_the_pass(tmp_path, monkeypatch):
    calls = []
    real = likely_roles.timeline
    monkeypatch.setattr(likely_roles, "timeline", lambda *a, **k: calls.append(1) or real(*a, **k))
    run_dir = plant(tmp_path, upto("web"))                                        # web running
    memo = FileMemo()
    first = snap(tmp_path, run_dir, memo=memo)
    for n in range(1, 4):                                                         # nuclei streams in: the build changes
        (run_dir / "nuclei.jsonl").write_text("".join(json.dumps(
            {"template-id": f"tech-{k}", "info": {"severity": "info", "name": "t"}, "host": "http://192.0.2.21:80",
             "ip": "192.0.2.21", "port": "80"}) + "\n" for k in range(n)))
        assert hints(snap(tmp_path, run_dir, memo=memo)) == hints(first)
    assert len(calls) == 1
    plant(tmp_path, upto("tls"))                                                  # web done: its data now counts
    snap(tmp_path, run_dir, memo=memo)
    assert len(calls) == 2


def test_r3_a_device_whose_view_cannot_be_stripped_is_compared_whole_never_a_feed_failure(tmp_path, monkeypatch):
    run_dir = plant(tmp_path, upto("smb"))
    real = likely_roles.strip
    monkeypatch.setattr(likely_roles, "strip", lambda d, done: (_ for _ in ()).throw(ValueError("odd")) if d["id"] == "192.0.2.26"
                        else real(d, done))
    s = snap(tmp_path, run_dir, memo=FileMemo())
    assert s is not None and hints(s)


def test_r3_the_view_compare_equals_the_whole_compare_on_the_hints():
    """The pass's output depends on a device only through strip(d, ready): stripping to a prefix of the done stages is the same as
    stripping the stripped view to it, so a memo hit on equal views gives the hints a recompute would."""
    devs = _varied(120, seed=7)
    table, roles = tables()
    for k in range(2, len(STD) - 1):
        ready = STD[:k]
        views = [likely_roles.strip(d, frozenset(ready)) for d in devs]
        assert likely_roles.timeline(views, ready=ready, fragile_judged=True, rules=table, role_rules=roles) == \
            likely_roles.timeline(devs, ready=ready, fragile_judged=True, rules=table, role_rules=roles)
