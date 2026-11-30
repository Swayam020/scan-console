"""NEXT 275 (Swayam 30 Nov "Yes, right after layout"; spec /data/agentic/briefs/next275/SPEC.md with the pen's rulings): while a
scan runs, a device no role rule named yet moves into a "Likely …" group once the scan holds a clue, as each stage ends, and the
final analyse step stays the record. Pure functions over the stage files already written (feedview's live build), no new packets,
no engine stage touched. Rulings: B (maker-only labels wait for the fragile judgement at the ports hand-off), hints freeze under a
Stop, a role-rule hint uses the final group's words. The LAN view gets nothing new (pinned).
RED list numbers are the spec's. Synthetic addresses (RFC 5737) and MACs only. Written before the build (needs 270's likely_roles)."""
import copy
import json
import time
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import FileMemo, lan_view, snapshot
from app.manager import ScanManager
from helpers import plant_run
from test_feed_live import RUN, STARTED, _stages

REPO = Path(__file__).resolve().parents[1]
OUI = {"001B21": "Intel Corporate", "F01898": "Apple, Inc.", "000585": "Juniper Networks", "00005E": "ICANN, IANA Department"}
ORDER = ("discover", "ports", "versions", "vulns", "analyse")

# ip -> (mac, open ports, versions rows): an Intel PC with RPC, an Apple phone, a Juniper switch, a Linux box (role rule: 22),
# a private-MAC phone, and a device with nothing to go on
H = {
    "192.0.2.21": ("00:1b:21:00:00:21", [135, 139], []),
    "192.0.2.22": ("f0:18:98:00:00:22", [62078], []),
    "192.0.2.23": ("00:05:85:00:00:23", [], []),
    "192.0.2.24": ("00:1b:21:00:00:24", [22], [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": "9.6",
                                                "cpes": []}]),
    "192.0.2.25": ("da:00:00:00:00:25", [], []),
    "192.0.2.26": ("00:00:5e:00:53:26", [], []),
}


@pytest.fixture(autouse=True)
def oui(monkeypatch):
    monkeypatch.setattr(feedview, "_oui_table", lambda: OUI)


def plant(root, upto, *, last="running", auto=None, hosts=H, state="running"):
    """A run whose stages before ORDER[upto] are done with their files and the one at upto in `last`. `auto` is run.json's
    auto_fragile record (None: not judged yet; the pipeline records it at the ports hand-off)."""
    files = {"discover": {"hosts.json": [{"ip": ip, "mac": m, "seen_by": "arp"} for ip, (m, _, _) in hosts.items()]},
             "ports": {"ports.json": {ip: [{"port": p, "proto": "tcp", "state": "open"} for p in ps] for ip, (_, ps, _) in hosts.items()}},
             "versions": {"versions.json": {ip: {"ports": v or [{"port": p, "proto": "tcp"} for p in ps], "hostscripts": {}}
                                            for ip, (_, ps, v) in hosts.items()}}}
    bodies = {n: json.dumps(b) for st in ORDER[:upto] for n, b in files.get(st, {}).items()}
    stages = _stages(upto, last=last)
    extra = {"stages": {k: v for k, v in stages.items() if k in ORDER}}
    if auto is not None:
        extra["auto_fragile"] = auto
    site_dir = Path(root) / "runs" / ui_fixture.SITE
    ui_fixture.make_site(Path(root)) if not (Path(root) / "sites").exists() else None
    return plant_run(site_dir, RUN, files=bodies, state=state, profile="standard", started=STARTED, finished=None,
                     engagement=ui_fixture.EID, extra=extra)


def snap(root, run_dir, *, lan=False, status_over=None, memo=None):
    status = {**ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name), "state": "running", "running": True,
              **(status_over or {})}
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=memo or FileMemo(), lan=lan,
                    sites_root=Path(root) / "sites")


def hints(s):
    return [e for e in s["events"] if e["type"] == "update" and e.get("what") == "role_hint"]


def last_hint(s):
    out = {}
    for e in hints(s):
        out[e["id"]] = e["patch"]["role_likely"]
    return out


# -- engine, pure (likely_roles.provisional) ---------------------------------------------------------------------------------------

def _prov(devices, done, judged=True):
    from scanengine import likely_roles, rules
    table, errors = likely_roles.load(REPO / "config" / "likely-roles.yml")
    assert errors == []
    ruleset = rules.load_layers(REPO / "config" / "rules.yml", None)
    return likely_roles.provisional(devices, done=set(done), fragile_judged=judged, rules=table, role_rules=ruleset.roles)


def _dev(ip, vendor, macs, ports=(), fragile=False, **kw):
    return {"id": ip, "ips": [ip], "macs": list(macs), "vendor": vendor, "fragile": fragile,
            "ports": [{"port": p, "proto": "tcp"} for p in ports], **kw}


def test_red1_the_ports_tier_is_the_270_table_first_match():
    from scanengine import likely_roles
    devs = [_dev("192.0.2.21", "Intel Corporate", ["00:1b:21:00:00:21"], [135, 139]),
            _dev("192.0.2.22", "Apple, Inc.", ["f0:18:98:00:00:22"], [62078]),
            _dev("192.0.2.25", "Private", ["da:00:00:00:00:25"])]
    want = copy.deepcopy(devs)
    likely_roles.assign([{**d, "role": "unknown"} for d in want], likely_roles.load(REPO / "config" / "likely-roles.yml")[0])
    got = _prov(devs, {"discover", "ports"})
    assert {i: h["rule"] for i, h in got.items() if h} == {"192.0.2.21": "windows-rpc", "192.0.2.22": "apple-mobile",
                                                          "192.0.2.25": "personal-private-mac"}
    assert all(h["stage"] == "ports" for h in got.values() if h)


def test_red2_ruling_b_nothing_before_the_fragile_judgement_and_no_maker_guess_on_a_fragile_device():
    devs = [_dev("192.0.2.23", "Juniper Networks", ["00:05:85:00:00:23"]),
            _dev("192.0.2.21", "Intel Corporate", ["00:1b:21:00:00:21"], [80], fragile=True),
            _dev("192.0.2.22", "Apple, Inc.", ["f0:18:98:00:00:22"], [62078], fragile=True)]
    assert not any(_prov(devs, {"discover"}, judged=False).values())             # after discover: no split yet (B)
    assert not any(_prov(devs, {"discover", "ports"}, judged=False).values())    # ports done but no judgement recorded: none
    got = _prov(devs, {"discover", "ports"})
    assert got["192.0.2.23"]["rule"] == "network-gear"
    assert got["192.0.2.21"] is None                                              # maker-only on a fragile device: never
    assert got["192.0.2.22"]["rule"] == "apple-mobile"                            # a port rule still labels it (270 S4)


def test_red3_fields_of_a_stage_not_done_are_never_read():
    d = _dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])
    d["ports"][0].update(product="OpenSSH", service="ssh")
    assert _prov([d], {"discover"}, judged=False) == {"192.0.2.24": None}
    got = _prov([copy.deepcopy(d)], {"discover", "ports"})["192.0.2.24"]
    assert got["stage"] == "ports" and not got["rule"].startswith("role:")       # versions not done: no role rule yet


def test_red4_a_role_rule_gives_a_hint_in_the_final_groups_words_and_never_the_role():
    d = _dev("192.0.2.24", "Intel Corporate", ["00:1b:21:00:00:24"], [22])
    got = _prov([d], {"discover", "ports", "versions"})["192.0.2.24"]
    assert got["rule"] == "role:linux" and got["stage"] == "versions"
    assert got["label"] == "Server"                                                # feed.js ASSET_CLASSES one (pen ruling 3)
    assert "linux" in got["why"] and "rules.yml" in got["source"]
    assert d.get("role") in (None, "unknown") and "role" not in got


def test_red4b_a_maker_only_role_rule_skips_a_fragile_device():
    cam = _dev("192.0.2.30", "Hikvision Digital Technology", ["00:11:22:00:00:30"], [80], fragile=True)
    got = _prov([cam], {"discover", "ports", "versions"})["192.0.2.30"]
    assert got is None or not got["rule"].startswith("role:camera")


@pytest.mark.parametrize("dev", [
    _dev("192.0.2.40", "", []),                                                  # routed: no MAC, no maker
    _dev("192.0.2.41", "Unknown vendor", ["00:11:22:33:44:41"]),
    _dev("192.0.2.42", "Opportunity Systems", ["00:11:22:33:44:42"]),
], ids=["routed", "no-maker", "unlisted-maker"])
def test_red5_unknown_network_too_little_gives_no_hint(dev):
    assert _prov([dev], {"discover", "ports"}) == {dev["id"]: None}


# -- feedview -----------------------------------------------------------------------------------------------------------------------

def test_red6_two_polls_over_unchanged_files_are_byte_identical(tmp_path):
    run_dir = plant(tmp_path, 2, auto={})
    a, b = snap(tmp_path, run_dir), snap(tmp_path, run_dir)
    assert hints(a) and json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_red7_one_event_per_change_stamped_with_the_stage_end_and_no_withdrawal(tmp_path):
    s = snap(tmp_path, plant(tmp_path, 3, auto={}))                   # versions done, vulns running
    ev = hints(s)
    per = {}
    for e in ev:
        per.setdefault(e["id"], []).append(e)
    for did, es in per.items():
        labels = [e["patch"]["role_likely"] and e["patch"]["role_likely"]["label"] for e in es]
        assert all(x != y for x, y in zip(labels, labels[1:])), (did, labels)   # the same label never sent twice
        assert all(e["patch"]["role_likely"] is not None for e in es), (did, es)  # B: nothing is ever withdrawn
    ports_end = next(e["t"] for e in s["events"] if e["type"] == "stage" and e["name"] == "ports" and e["state"] == "done")
    assert all(e["t"] >= ports_end for e in ev)
    assert last_hint(s)["192.0.2.24"]["rule"] == "role:linux"
    assert "192.0.2.26" not in last_hint(s)                                       # nothing to go on: no event at all


def test_red8_the_record_always_carries_role_likely_so_a_stale_hint_is_cleared(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    s = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name,
                 ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name), memo=FileMemo(),
                 sites_root=run_dir.parents[2] / "sites")
    roles = [e for e in s["events"] if e["type"] == "update" and e["what"] == "role"]
    assert roles and all("role_likely" in e["patch"] for e in roles)


@pytest.mark.parametrize("kind", ["full", "stopped", "partial", "imported", "interrupted"])
def test_red9_a_run_that_is_not_live_has_no_hint_events(tmp_path, kind):
    run_dir, _ = ui_fixture.plant(tmp_path, kind)
    s = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name,
                 ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name), memo=FileMemo(),
                 sites_root=run_dir.parents[2] / "sites")
    assert hints(s) == []


def test_red10_lan_gets_no_hint_event_and_its_output_is_as_without_hints(tmp_path, monkeypatch):
    s = snap(tmp_path, plant(tmp_path, 3, auto={}))
    assert hints(s)                                                                # the analyst view has them
    out = lan_view(s)
    assert not [e for e in out["events"] if e.get("what") == "role_hint"]
    bare = copy.deepcopy(s)
    bare["events"] = [e for e in bare["events"] if e.get("what") != "role_hint"]
    assert json.dumps(lan_view(bare), sort_keys=True) == json.dumps(out, sort_keys=True)
    assert "role_likely" not in json.dumps(out)


def test_red12_the_pass_is_fast_on_a_big_network():
    from scanengine import likely_roles
    devs = [_dev(f"10.{i // 65536}.{i // 256 % 256}.{i % 256}", "Intel Corporate", [f"00:1b:21:00:{i // 256:02x}:{i % 256:02x}"],
                 [135] if i % 3 else [22]) for i in range(1024)]
    t0 = time.perf_counter()
    _prov(devs, {"discover", "ports", "versions"})
    assert time.perf_counter() - t0 < 0.05 + 0.2                                   # 50 ms budget; loads of both tables included
    assert hasattr(likely_roles, "provisional")


def test_red15_the_hint_class_words_are_the_consoles_own():
    from scanengine import likely_roles
    js = (REPO / "app" / "static" / "ui" / "feed.js").read_text()
    for role, os_, want in [("linux", "", "Server"), ("windows", "Windows 11 Pro", "Endpoint"),
                            ("windows", "Windows Server 2022", "Server"), ("printer", "", "Printer or camera"),
                            ("switch", "", "Network device"), ("domain-controller", "", "Server")]:
        assert likely_roles.hint_class_word(role, os_) == want, role
        assert f"one: '{want}'" in js


@pytest.mark.parametrize("hold", ["stopping", "marker"])
def test_red14_no_new_hint_while_a_stop_is_out_and_the_shown_ones_stay(tmp_path, hold):
    """Pen ruling (30 Nov, simple form): while the manager says stopping or the stop-not-confirmed marker exists, no new role_hint
    event; the ones of the last snapshot before the hold stay (FileMemo). A fresh memo under the hold emits none (fails closed)."""
    from app.manager import STOP_MARKER
    memo = FileMemo()
    before = hints(snap(tmp_path, plant(tmp_path, 2, auto={}), memo=memo))         # ports done: T2 hints
    assert before and not any(e["patch"]["role_likely"]["rule"].startswith("role:") for e in before)
    run_dir = plant(tmp_path, 3, auto={})                                         # versions done: T3 would come now
    over = {"stopping": True} if hold == "stopping" else None
    if hold == "marker":
        (run_dir / STOP_MARKER).write_text('{"launched": true}')
    assert hints(snap(tmp_path, run_dir, memo=memo, status_over=over)) == before
    assert hints(snap(tmp_path, run_dir, memo=FileMemo(), status_over=over)) == []
