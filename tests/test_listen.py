"""NEXT 495b: the passive listener (§6, §7.2, §8.4) and its wiring, spec tests 8 and 10.

Offline throughout: every capture here is a fake tcpdump (tests/test_guard_listen.py's helpers) with the real
/usr/bin/timeout; nothing names a real interface for capture and no packet leaves the box. The pipeline cases run a
real Guard through run_pipeline with the stage registry and analyse stubbed, so the listener's start, pacing, merge,
hand-off, Stop and loop end are exercised on the real door. The names the fixture frames carry appear in no file the
run writes, no audit line and no output (test 10).
"""
import ipaddress
import json
import os
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import make_ctx, make_scope
from scanengine import guard as guard_mod
from scanengine import listen, listendecode, pipeline, report_main, seenview
from scanengine.grammar import Refused
from scanengine.guard import ListenSetup
from scanengine.run import RUN_SCHEMA, RunState, StageState
from scanengine.site import SiteError, _listen_read
from scanengine.stages import StageResult
from test_guard_listen import (audit, build_guard, ethernet_iface, fake_tcpdump, group_dead, pgids,
                               ready_guard, setup_for, wait_for)
from test_listendecode import (SRC, arp_frame, host_announcement, label, mdns_answer, nb137, pcap,
                               rr, ssdp_notify, udp_frame)

SITE_ON = SimpleNamespace(listen=True)
SITE_OFF = SimpleNamespace(listen=False)
PHONE = "Alice-iPhone"
DESKTOP = "DESKTOP-AB12CD"
TXT_MODEL = "model=Model-XYZ"
CONFIG = Path(__file__).resolve().parents[1] / "config"
T_FRAMES = ("192.0.2.5", "192.0.2.7", "192.0.2.99")


# --- fixtures -----------------------------------------------------------------------------------

def frame_set() -> list[bytes]:
    """One kept announcement per family, each carrying a name a rule or the no-names test watches."""
    mdns = mdns_answer([rr(label("_ipp._tcp.local"), 12, label(f"{PHONE}._ipp._tcp.local")),
                        rr(label(f"{PHONE}._ipp._tcp.local"), 16, bytes([len(TXT_MODEL)]) + TXT_MODEL.encode())])
    return [
        udp_frame(SRC, 5353, 5353, mdns),
        udp_frame(SRC, 137, 137, nb137(name=DESKTOP, suffix=0x00)),
        udp_frame("192.0.2.7", 138, 138, host_announcement("192.0.2.7")),
        udp_frame("192.0.2.7", 1900, 1900, ssdp_notify(server=f"Linux/5.4 UPnP/1.0 {PHONE}")),
        arp_frame("192.0.2.99", "192.0.2.1"),
    ]


def new_state(stages=("discover",)) -> RunState:
    return RunState(id="20261206_120000", range="192.0.2.0/24", profile="standard",
                    started="2026-12-06T12:00:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                    stages={name: StageState() for name in [*stages, "analyse"]})


def run_dir(tmp_path: Path) -> Path:
    """The run folder the guard writes to as well (build_guard's tmp_path/run)."""
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    return run


def on_ctx(guard, run: Path, setup: ListenSetup | None = None):
    ctx = make_ctx(run, guard, scope=make_scope(["192.0.2.0/24"]))
    ctx.config_dir = CONFIG
    ctx.site = SITE_ON
    ctx.listen_setup = setup if setup is not None else getattr(guard, "_listen_setup", None)
    ctx.listen_skip = None
    return ctx


def listening_guard(tmp_path: Path, monkeypatch, *, targets=T_FRAMES, local=(), **fake_kw):
    """A guard whose listener vets, whose fake writes `fake_kw`'s pcap, with the short CHUNK_S of test 8."""
    iface = ethernet_iface()
    fake = fake_tcpdump(tmp_path, **fake_kw)
    guard = build_guard(tmp_path, listen=setup_for(iface, tuple(targets), local=tuple(local)), listen_bin=str(fake))
    ok, rid, text = guard.listen_ready()
    if not ok:
        pytest.skip(f"the listener is not usable on this host: {rid}: {text}")
    monkeypatch.setattr(guard_mod, "CHUNK_S", 2)
    monkeypatch.setattr(guard_mod, "MIN_CHUNK_S", 1)
    return guard, fake


@pytest.fixture(autouse=True)
def _no_listener_outlives_a_test(tmp_path, monkeypatch):
    """A failed assertion must not leave the non-daemon thread behind, writing into a tmp dir pytest then removes."""
    started = []
    real = listen.begin

    def begin(state, ctx):
        listener = real(state, ctx)
        started.append(listener)
        return listener

    monkeypatch.setattr(listen, "begin", begin)
    yield
    for listener in started:
        listener.finish()


def doc(run: Path) -> dict:
    return json.loads((run / "listen.json").read_text())


def count(run: Path, key: str) -> int:
    """One chunk counter while listen.json may not exist yet (it is written after the first chunk, §7.2)."""
    try:
        return int(doc(run)["chunks"][key])
    except (OSError, KeyError, ValueError):
        return 0


def files_with_text(root: Path, needles: list[bytes]) -> list[Path]:
    """Every file under root whose bytes hold any needle: the run folder's own grep, not a listed set."""
    hits = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if any(needle in data for needle in needles):
            hits.append(path)
    return sorted(hits)


# --- the seen-hints table (§8.4) ------------------------------------------------------------------

def test_the_shipped_hint_table_loads_and_the_first_match_wins():
    rules, errors = listen.load_hints(CONFIG / "seen-hints.yml")
    assert errors == () and rules
    assert all(rule.cls in listen.SEEN_CLASSES for rule in rules)
    phone = listendecode.Fact(ip=SRC, source="mdns", names=(PHONE,))
    assert listen.match_hint(rules, phone).id == "phone-apple"
    printer = listendecode.Fact(ip=SRC, source="mdns", services=("_ipp._tcp.local",), names=("prn-1._ipp._tcp.local",))
    assert listen.match_hint(rules, printer).id == "printer-service"
    desktop = listendecode.Fact(ip=SRC, source="netbios", names=(DESKTOP,), netbios_suffix=0x00)
    assert listen.match_hint(rules, desktop).id == "windows-pc"
    assert listen.match_hint(rules, listendecode.Fact(ip=SRC, source="llmnr")) is None   # no input, no hint


@pytest.mark.parametrize("raw, needle", [
    ({"seen": [{"id": "a", "class": "phone", "words": "w", "when": {"service_any": ["_x._tcp.local"]},
                "colour": "red"}]}, "colour"),
    ({"seen": [{"id": "a", "class": "toaster", "words": "w", "when": {"ssdp_device_any": ["urn:x"]}}]}, "toaster"),
    ({"seen": [{"id": "a", "class": "phone", "words": "w", "when": {"name_token_any": ["("]}}]}, "regex"),
    ({"seen": [{"id": "a", "class": "phone", "words": "w", "when": {"bogus_any": ["x"]}}]}, "bogus_any"),
    ({"seen": [{"id": "a", "class": "phone", "words": "w", "when": {}}]}, "when"),
    ({"seen": [{"id": "a", "class": "phone", "words": "w", "when": {"browser_flags_any": ["x"]}}]}, "browser"),
    ({"seen": [{"id": "a", "class": "phone", "words": "w", "when": {"netbios_suffix_any": [256]}}]}, "suffix"),
    ({"seen": [{"id": "a", "id2": "b", "class": "phone", "words": "w", "when": {"name_token_any": ["x"]}}]}, "id2"),
    ({"rules": []}, "seen"),
    ([], "mapping"),
])
def test_a_bad_hint_table_gives_no_hints_at_all(raw, needle):
    rules, errors = listen.parse_hints(raw)
    assert rules == () and errors
    assert any(needle in error for error in errors), errors


# NEXT 644: what the office announced and the listener heard. (services, TXT strings, class, rule id); names are made up.
SEEN_SHIPPED = [
    (("_raop._tcp.local",), (), "other", "apple-device"),
    (("_companion-link._tcp.local",), (), "other", "apple-device"),
    (("_device-info._tcp.local",), ("model=Mac99,1",), "other", "apple-device-model"),
    (("_device-info._tcp.local",), ("model=iPad99,1",), "other", "apple-device-model"),
    (("_device-info._tcp.local",), ("model=AppleTV99,1",), "other", "apple-device-model"),
    (("_airplay._tcp.local",), ("model=AudioAccessory99,1",), "other", "apple-device-model"),
    (("_device-info._tcp.local",), ("model=iPAD99,1",), "other", "apple-device-model"),    # any case
    (("_googlecast._tcp.local",), ("md=Cast-Unit",), "tv", "media-cast"),
    (("_airplay._tcp.local",), ("model=Speaker-XYZ",), "tv", "media-cast"),
    (("_airplay._tcp.local",), (), "tv", "media-cast"),
    (("_psia._tcp.local",), (), "camera", "camera-service"),
    (("_onvif._tcp.local",), (), "camera", "camera-service"),
    (("_ipps._tcp.local",), (), "printer", "printer-service"),
    (("_uscan._tcp.local",), (), "printer", "printer-service"),
    (("_uscans._tcp.local",), (), "printer", "printer-service"),
    (("_ipp._tcp.local",), (), "printer", "printer-service"),
]


# Ordering: (instance name, services, TXT, class, rule id). The first rule wins, so these pin the table's order.
SEEN_ORDER = [
    ("Alice-iPhone", ("_raop._tcp.local",), (), "phone", "phone-apple"),
    ("Unit-A", ("_ipp._tcp.local",), ("model=Mac99,1",), "printer", "printer-service"),
    ("Unit-A", ("_psia._tcp.local", "_airplay._tcp.local"), (), "camera", "camera-service"),
    ("Unit-A", ("_googlecast._tcp.local", "_raop._tcp.local"), (), "tv", "media-cast"),
    ("Unit-A", ("_airplay._tcp.local", "_raop._tcp.local"), ("model=Speaker-XYZ",), "tv", "media-cast"),
    ("Unit-A", ("_airplay._tcp.local", "_raop._tcp.local"), ("model=AppleTV99,1",), "other", "apple-device-model"),
]


def heard(services, txt=(), name="Unit-A"):
    """The listener's own record shape: an mDNS answer from a documentation address, decoded by listendecode."""
    records = [rr(label(svc), 12, label(f"{name}.{svc}")) for svc in services]
    records += [rr(label(f"{name}.{services[0]}"), 16, bytes([len(t)]) + t.encode()) for t in txt]
    frame = udp_frame(SRC, 5353, 5353, mdns_answer(records), dst_ip="224.0.0.251")
    result = listendecode.decode_bytes(pcap([frame]), targets=frozenset({SRC}))
    assert len(result.facts) == 1
    rules, errors = listen.load_hints(CONFIG / "seen-hints.yml")
    assert errors == ()
    return listen.match_hint(rules, result.facts[0])


@pytest.mark.parametrize("services, txt, cls, rule_id", SEEN_SHIPPED)
def test_shipped_hints_name_what_the_listener_heard(services, txt, cls, rule_id):
    hit = heard(services, txt)
    assert hit is not None and (hit.cls, hit.id) == (cls, rule_id)


@pytest.mark.parametrize("name, services, txt, cls, rule_id", SEEN_ORDER)
def test_shipped_hint_order_gives_the_first_rule(name, services, txt, cls, rule_id):
    hit = heard(services, txt, name)
    assert hit is not None and (hit.cls, hit.id) == (cls, rule_id)


@pytest.mark.parametrize("model", ["model=Unit-XYZ", "model=MacroDevice", "model=Machine-7", "model=WatchGuard-T20",
                                   "model=Watchdog", "model=xmodel=Mac1,1", "xmodel=Mac1,1", "model=Mac1"])
def test_a_model_that_is_not_apples_says_nothing(model):
    assert heard(("_device-info._tcp.local",), (model,)) is None


@pytest.mark.parametrize("services", [(), ("_device-info._tcp.local",), ("_http._tcp.local",),
                                      ("_workstation._tcp.local",)])
def test_shipped_hints_say_nothing_without_a_matching_announcement(services):
    rules, _ = listen.load_hints(CONFIG / "seen-hints.yml")
    assert listen.match_hint(rules, listendecode.Fact(ip=SRC, source="mdns", services=services)) is None


def test_seenview_accepts_every_class_and_id_the_shipped_table_gives(tmp_path):
    rules, _ = listen.load_hints(CONFIG / "seen-hints.yml")
    pairs = {(rule.cls, rule.id) for rule in rules}
    devices = [{"id": f"192.0.2.{i}", "ips": [f"192.0.2.{i}"], "role": "unknown"} for i in range(len(pairs))]
    rows = [{"ip": d["id"], "class": c, "rule": r, "arp": False} for d, (c, r) in zip(devices, sorted(pairs))]
    seenview.attach(devices, rows)
    assert [(d["seen"]["class"], d["seen"]["rule"]) for d in devices] == sorted(pairs)


def test_hint_tokens_are_whole_words_case_folded_and_survive_scrub():
    raw = {"seen": [{"id": "phone", "class": "phone", "words": "w", "when": {"name_token_any": ["iphone"]}}]}
    rules, errors = listen.parse_hints(raw)
    assert errors == ()
    typed = listendecode.Fact(ip=SRC, source="mdns", names=("ALICE-IPHONE", "NotAnIPhoneHere",
                                                             "ZiphoneZ", "A‮LICE-iPhone\x07"))
    assert listen.match_hint(rules, typed).id == "phone"
    assert listen.match_hint(rules, listendecode.Fact(ip=SRC, source="mdns", names=("ZiphoneZ",))) is None


def test_an_unreadable_hint_file_is_an_error_not_a_crash(tmp_path):
    rules, errors = listen.load_hints(tmp_path / "no-such-hints.yml")
    assert rules == () and errors


@pytest.mark.parametrize("hints", [
    "seen:\n  - id: a\n    class: [phone]\n    words: w\n    when: {name_token_any: [x]}\n",
    "seen:\n  - id: a\n    class: {x: 1}\n    words: w\n    when: {name_token_any: [x]}\n",
    b"seen: []\n# \xff\n",
    "seen: " + "[" * 5000 + "]" * 5000 + "\n",
], ids=["class-list", "class-map", "non-utf8", "deep-yaml"])
def test_a_bad_hints_table_stops_the_listener_only_and_the_scan_goes_on(tmp_path, monkeypatch, hints):
    """MINOR 1, probe X1's four forms: the strict loader raises nothing into the scan; the listener is off for the
    run (audited once, the error in listen.json) and discover still runs."""
    config = tmp_path / "config"
    config.mkdir()
    (config / "seen-hints.yml").write_bytes(hints if isinstance(hints, bytes) else hints.encode())
    run = run_dir(tmp_path)
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()))
    ctx = on_ctx(guard, run)
    ctx.config_dir = config
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: {})
    ran = []
    state = pipeline.run_pipeline(new_state(["discover"]), ctx, {}, {
        "discover": lambda c: ran.append(1) or StageResult("done")})
    assert ran == [1] and state.stages["discover"].state == "done" and state.state == "done"
    assert state.listen["setting"] is True and state.listen["state"] == "skipped"
    assert state.listen["reason"] == "hints"
    saved = doc(run)
    assert saved["state"] == "skipped"
    assert saved["reason"] == {"id": "hints", "text": "the seen-hints table could not be loaded"}
    assert saved["hints_error"] and all(isinstance(error, str) for error in saved["hints_error"])
    lines = [line for line in audit(tmp_path) if line["result"] == "LISTEN-HINTS"]
    assert len(lines) == 1
    fixed = {key: value for key, value in lines[0].items() if key not in ("ts", "run")}
    assert fixed == {"result": "LISTEN-HINTS", "tool": guard_mod.LISTEN_TOOL, "args": [],
                     "reason": "the seen-hints table could not be loaded"}
    assert not any("seen-hints.yml" in json.dumps(line) or str(config) in json.dumps(line)
                   for line in audit(tmp_path))       # the table's name and path never reach the audit
    assert not (run / "listen.log").exists()           # no capture ever started


# --- the listener's own state machine (§6, §7.2) ---------------------------------------------------

def test_off_writes_nothing_and_says_so_in_run_json(tmp_path):
    run = run_dir(tmp_path)
    guard = build_guard(tmp_path)                     # no setup: the site is off
    ctx = on_ctx(guard, run)
    ctx.site = SITE_OFF
    ctx.listen_setup = None
    state = new_state()
    listener = listen.begin(state, ctx)
    listener.finish()
    assert state.listen == {"setting": False, "state": "off", "reason": None, "devices": 0, "chunks": 0}
    assert not (run / "listen.json").exists() and not (run / "listen.log").exists()
    assert pgids(run) == [] and guard.listen_tool_rows() == {}
    assert all(line["tool"] != guard_mod.LISTEN_TOOL for line in audit(tmp_path))


def _skipped(tmp_path, guard):
    run = run_dir(tmp_path)
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert listener.thread is None                     # a skip starts no thread
    assert state.listen["setting"] is True and state.listen["state"] == "skipped"
    assert pgids(run) == []
    saved = doc(run)
    assert saved["state"] == "skipped" and saved["reason"]["id"] == state.listen["reason"]
    return state.listen["reason"]


def test_each_guard_skip_reason_reaches_the_summary(tmp_path, monkeypatch):
    iface = ethernet_iface()
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(guard_mod.tools, "has_raw_caps", lambda path: False)
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for(iface),
                                          listen_bin=str(fake_tcpdump(tmp_path)))) == "no-rights"
    monkeypatch.undo()
    plain = tmp_path / "plain-tcpdump"
    plain.write_text("x")
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for(iface),
                                          listen_bin=str(plain))) == "tools"
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for("any"))) == "no-link"
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for(iface, ()))) == "no-target"
    many = tuple(f"198.51.100.{2 * i}" for i in range(70))
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for(iface, many, net="198.51.100.0/24"),
                                          scope=make_scope(["198.51.100.0/24"]))) == "blocks"
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for(iface, ("192.0.2.10",),
                                                                     local=("192.0.2.10",)))) == "filter"
    late = datetime.now(timezone.utc) + timedelta(seconds=20)
    assert _skipped(tmp_path, build_guard(tmp_path, listen=setup_for(iface), not_after=late)) == "window"


def test_a_skipped_listener_writes_its_document_once(tmp_path):
    run = run_dir(tmp_path)
    late = datetime.now(timezone.utc) + timedelta(seconds=20)
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()), not_after=late)
    state = new_state()
    listen.begin(state, on_ctx(guard, run))
    saved = doc(run)
    assert saved["setting"] is True and saved["state"] == "skipped"
    assert saved["reason"] == {"id": "window", "text": "too little of the window left to listen"}
    assert stat.S_IMODE(os.stat(run / "listen.json").st_mode) == 0o600
    assert saved["promiscuous"] in (True, False, None)
    assert set(saved["multicast_joined"]) == {"mdns", "llmnr", "ssdp"}
    assert saved["chunks"]["run"] == 0 and saved["devices"] == []


def test_the_real_no_link_skip_document_keeps_the_sentence(tmp_path):
    """NIT-B: the listener's own no-link skip document (not a planted fixture) makes present() true, so the
    §9.5 no-link sentence prints."""
    guard = build_guard(tmp_path, listen=setup_for("any"))
    run = run_dir(tmp_path)
    state = new_state()
    listen.begin(state, on_ctx(guard, run))
    assert state.listen["reason"] == "no-link"
    ok = seenview.present(run)
    note = report_main.listener_note(state.listen, ok)
    assert ok is True
    assert note.endswith("not an Ethernet network.")


def test_the_listener_stops_on_a_short_window_before_asking_the_door(tmp_path, monkeypatch):
    """L3: the loop's own window check (MIN_CHUNK_S + 15 s) stops it, so the door's refusal is never needed: no
    chunk is asked for and no REFUSED line is written."""
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    guard.not_after = datetime.now(timezone.utc) + timedelta(seconds=5)   # under MIN_CHUNK_S (1) + 15
    ctx = on_ctx(guard, run)
    state = new_state()
    listener = listen.begin(state, ctx)
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=15)
    listener.finish()
    assert state.listen["state"] == "stopped" and state.listen["reason"] == "window"
    saved = doc(run)
    assert saved["reason"] == {"id": "window", "text": guard_mod.LISTEN_SHORT_WINDOW}
    assert saved["chunks"]["run"] == 0
    assert [line for line in audit(tmp_path) if line.get("tool") == guard_mod.LISTEN_TOOL] == []


def test_a_timer_chunk_merges_its_facts_and_never_stores_a_name(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = listening_guard(tmp_path, monkeypatch, raw=pcap(frame_set()))
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert listener.thread is not None and not listener.thread.daemon
    assert wait_for(lambda: count(run, "run") >= 1, timeout=15)
    listener.finish()
    assert state.listen["state"] == "done"
    saved = doc(run)
    devices = {row["ip"]: row for row in saved["devices"]}
    assert set(devices) == set(T_FRAMES)
    assert devices[SRC]["class_hint"] == "phone" and devices[SRC]["hint_reason"] == "phone-apple"
    assert devices[SRC]["mac"] is None and devices["192.0.2.99"]["mac"] == "00:00:5e:00:53:a1"
    assert "arp" in devices["192.0.2.99"]["sources"] and "mdns" in devices[SRC]["sources"]
    assert saved["chunks"]["ended_finish"] + saved["chunks"]["ended_timer"] >= 1
    assert saved["counts"]["kept"]["mdns"] >= 1 and saved["counts"]["kept"]["arp"] >= 1
    text = json.dumps(saved)
    assert "Alice" not in text and "DESKTOP" not in text and TXT_MODEL not in text
    assert files_with_text(run, [n.encode() for n in (PHONE, DESKTOP, TXT_MODEL)]) == []
    assert files_with_text(run, [b"192.0.2.99"]) == [run / "listen.json"]


def test_the_loop_end_takes_under_three_seconds_with_a_sleeping_fake(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    fake = fake_tcpdump(tmp_path, sleep=30)
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()), listen_bin=str(fake))
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: pgids(run), timeout=15)
    started = time.monotonic()
    listener.finish()
    assert time.monotonic() - started < 3
    assert not listener.thread.is_alive()
    assert all(group_dead(pgid) for pgid in pgids(run))


def test_a_hold_skips_one_chunk_and_counts_it_once_then_resumes(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    guard.hold_handoff()
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: count(run, "skipped_handoff") == 1, timeout=15)
    time.sleep(guard_mod.CHUNK_S + 0.2)               # a whole retry boundary passes while the hold stands
    assert count(run, "skipped_handoff") == 1   # one record for the cause, never one per poll
    allowed_before = len([l for l in audit(tmp_path) if l["result"] == "ALLOWED"])
    guard.widen_scope(guard.ctx.scope)                # the same scope is a legal widen, and it clears the hold
    assert wait_for(lambda: count(run, "run") >= 1, timeout=20)
    listener.finish()
    assert state.listen["state"] == "done"
    assert len([l for l in audit(tmp_path) if l["result"] == "ALLOWED"]) > allowed_before


def test_a_failed_hand_off_pauses_the_listener(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    listener.handoff_done(True)
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=15)
    listener.finish()
    assert state.listen["state"] == "paused" and state.listen["reason"] == "paused"
    saved = doc(run)
    assert saved["reason"] == {"id": "paused", "text": "paused: the hand-off did not complete"}
    assert saved["chunks"]["run"] == len(saved["chunks"]["rows"])
    assert pgids(run) == [] or all(group_dead(pgid) for pgid in pgids(run))


def test_a_stop_ends_the_thread_and_leaves_no_process(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = listening_guard(tmp_path, monkeypatch, sleep=30)
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: pgids(run), timeout=15)
    guard.stop()
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=15)
    listener.finish()
    assert state.listen["state"] == "stopped"
    assert all(group_dead(pgid) for pgid in pgids(run))


def test_a_capture_that_exits_1_at_once_fails_after_one_allowed_line(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"rc": 1})
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=15)
    listener.finish()
    assert state.listen["state"] == "failed" and state.listen["reason"] == "capture-failed"
    saved = doc(run)
    assert saved["reason"] == {"id": "capture-failed", "text": "the listener's capture exited 1"}
    assert saved["chunks"]["failed"] == 1
    assert len([l for l in audit(tmp_path) if l["result"] == "ALLOWED" and l["tool"] == guard_mod.LISTEN_TOOL]) == 1


def test_three_full_caps_in_a_row_stop_a_packet_storm(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"records": 10000, "rc": 0})
    state = new_state()
    started = time.monotonic()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=30)
    run_s = time.monotonic() - started
    listener.finish()
    assert state.listen["state"] == "stopped" and state.listen["reason"] == "packet-storm"
    assert doc(run)["reason"] == {"id": "packet-storm", "text": "packet storm"}
    allowed = len([l for l in audit(tmp_path) if l["result"] == "ALLOWED" and l["tool"] == guard_mod.LISTEN_TOOL])
    assert allowed <= -(-run_s // guard_mod.CHUNK_S) + 1        # ceil(run_s / CHUNK_S) + 1
    assert doc(run)["chunks"]["ended_cap"] == 3


def test_an_exception_in_merge_fails_the_listener_only(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    state = new_state()

    def boom(self, result):
        raise RuntimeError("merge")

    monkeypatch.setattr(listen.Listener, "_merge", boom)
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=15)
    listener.finish()
    assert state.listen["state"] == "failed" and state.listen["reason"] == "internal-error"
    assert doc(run)["reason"] == {"id": "internal-error", "text": "internal error: RuntimeError"}


def bare_listener(tmp_path: Path) -> listen.Listener:
    """A listener with its document and the shipped rules, no guard and no thread: the merge and counter units."""
    ctx = SimpleNamespace(run_dir=tmp_path, config_dir=CONFIG, guard=None, site=SITE_ON)
    listener = listen.Listener(SimpleNamespace(), ctx)
    listener.doc = listener._document()
    listener.hints = listen.load_hints(CONFIG / "seen-hints.yml")[0]
    return listener


def test_the_listener_matches_at_decode_time_and_drops_names_before_any_merge(tmp_path, monkeypatch):
    """NIT 7 (and the L1 mutant): the listener hands the decoder its matcher and the scanner's own addresses, and a
    fact reaches the merge with no name, TXT or SERVER word on it."""
    run = run_dir(tmp_path)
    seen, leaked = {}, []
    real_decode = listendecode.decode_fd

    def spy(fd, **kw):
        seen.update(kw)
        return real_decode(fd, **kw)

    monkeypatch.setattr(listendecode, "decode_fd", spy)
    guard, _ = listening_guard(tmp_path, monkeypatch, raw=pcap(frame_set()), local=("192.0.2.6",))
    real_merge = listen.Listener._merge

    def merge(self, result):
        if result is not None:
            leaked.extend(fact for fact in result.facts if fact.names or fact.txt or fact.server)
        return real_merge(self, result)

    monkeypatch.setattr(listen.Listener, "_merge", merge)
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: count(run, "run") >= 1, timeout=15)
    listener.finish()
    assert leaked == []                                 # no name ever waited for the chunk's merge
    assert callable(seen.get("match")) and seen.get("local_ips") == frozenset({"192.0.2.6"})
    rows = {row["ip"]: row for row in doc(run)["devices"]}
    assert rows[SRC]["hint_reason"] == "phone-apple"


def test_the_merge_is_indexed_by_ip_so_a_16_bit_block_is_bounded(tmp_path, monkeypatch):
    """MINOR 2: a /16 of facts (65 536 rows, then the same again) merges in bounded time: the row lookup is a dict
    beside the list, never a scan of every device."""
    monkeypatch.setattr(listen, "_igmp_text", lambda: "")
    listener = bare_listener(tmp_path)
    base = int(ipaddress.IPv4Address("198.18.0.0"))
    facts = [listendecode.Fact(ip=str(ipaddress.IPv4Address(base + i)), source="arp",
                               mac="00:00:5e:00:53:a1", arp_sender=True) for i in range(1 << 16)]
    started = time.monotonic()
    for fact in facts:
        listener._merge_fact(fact, "t1")
    for fact in facts:
        listener._merge_fact(fact, "t2")
    elapsed = time.monotonic() - started
    assert elapsed < 20, elapsed                        # a linear scan is quadratic: minutes at this size
    assert len(listener.doc["devices"]) == len(facts) and len(listener._rows) == len(facts)


def test_the_lowest_matching_rule_index_wins_not_the_first_heard(tmp_path, monkeypatch):
    """NIT 6: media-renderer is rule 6 and phone-apple rule 1; the earlier rule gives the device its class even when
    the later one was heard first."""
    monkeypatch.setattr(listen, "_igmp_text", lambda: "")
    listener = bare_listener(tmp_path)
    tv = listendecode.Fact(ip=SRC, source="ssdp", services=("urn:schemas-upnp-org:device:MediaRenderer:1",),
                           ssdp_device=("urn:schemas-upnp-org:device:MediaRenderer:1",))
    phone = listendecode.Fact(ip=SRC, source="mdns", names=(PHONE,))
    listener._merge_fact(listendecode._hinted(tv, listener._hint), "t1")
    assert listener.doc["devices"][0]["hint_reason"] == "media-renderer"
    listener._merge_fact(listendecode._hinted(phone, listener._hint), "t2")
    row = listener.doc["devices"][0]
    assert (row["class_hint"], row["hint_reason"]) == ("phone", "phone-apple")
    listener._merge_fact(listendecode._hinted(tv, listener._hint), "t3")       # a later match never lowers it back
    assert listener.doc["devices"][0]["hint_reason"] == "phone-apple"


def test_chunk_counters_keep_a_started_undecoded_chunk_apart(tmp_path, monkeypatch):
    """NIT 2: a finish already set starts nothing; a finish cut before the header ran but was not decoded; only a
    decoded chunk whose decode raised is decode_failed; a capture exit 1 is failed, never also a decode failure."""
    monkeypatch.setattr(listen, "_igmp_text", lambda: "")
    listener = bare_listener(tmp_path)
    chunks = listener.doc["chunks"]
    assert listener._finish_chunk({"end": "finish", "rc": None, "decoded": False, "result": None},
                                  "t", time.monotonic()) == "end"
    assert (chunks["run"], chunks["undecoded"], chunks["rows"]) == (0, 0, [])
    listener._finish_chunk({"end": "finish", "rc": -15, "decoded": False, "result": None}, "t", time.monotonic())
    assert (chunks["run"], chunks["ended_finish"], chunks["undecoded"], chunks["decode_failed"]) == (1, 1, 1, 0)
    listener._finish_chunk({"end": "timer", "rc": 124, "decoded": True, "result": None}, "t", time.monotonic())
    assert (chunks["run"], chunks["ended_timer"], chunks["decode_failed"]) == (2, 1, 1)
    listener._finish_chunk({"end": "failed", "rc": 1, "decoded": False, "result": None}, "t", time.monotonic())
    assert (chunks["run"], chunks["failed"], chunks["undecoded"], chunks["decode_failed"]) == (3, 1, 2, 1)


def test_multicast_joined_reads_only_the_scan_interfaces_block(monkeypatch):
    """NIT 3: lo and virbr0 hold FB0000E0 on this VM; only the scan NIC's own block says the scan NIC joined mDNS."""
    text = ("Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n"
            "1\tlo        :     2      V3\n"
            "\t\t\t\tFB0000E0     1 0:00000000\t0\n"
            "2\teth0      :     2      V3\n"
            "\t\t\t\tFC0000E0     1 0:00000000\t0\n"
            "3\tvirbr0    :     1      V3\n"
            "\t\t\t\tFB0000E0     1 0:00000000\t0\n")
    monkeypatch.setattr(listen, "_igmp_text", lambda: text)
    assert listen._multicast_joined("eth0") == {"mdns": False, "llmnr": True, "ssdp": False}
    assert listen._multicast_joined("lo") == {"mdns": True, "llmnr": False, "ssdp": False}
    assert listen._multicast_joined(None) == {"mdns": False, "llmnr": False, "ssdp": False}
    monkeypatch.setattr(listen, "_igmp_text", lambda: None)
    assert listen._multicast_joined("eth0") == {"mdns": False, "llmnr": False, "ssdp": False}


def test_an_other_refused_ends_the_listener_once_and_keeps_its_text_out(tmp_path, monkeypatch):
    """L2/R3-n1: any Refused that is not a hold or a closed window fails the run's listener in one record, never a
    retry: one door call and one REFUSED line, and the refusal's own words reach no file."""
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    calls = []

    def refused(decode, finish):
        calls.append(1)
        guard._audit({"result": "REFUSED", "tool": guard_mod.LISTEN_TOOL, "args": [],
                      "reason": "tool 'x' is not installed"})
        raise Refused("tool 'x' is not installed")

    monkeypatch.setattr(guard, "listen_chunk", refused)
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: not listener.thread.is_alive(), timeout=15)
    listener.finish()
    assert calls == [1]                                # the next boundary never retried it
    assert state.listen["state"] == "failed" and state.listen["reason"] == "refused"
    saved = doc(run)
    assert saved["reason"] == {"id": "refused", "text": "the listener's capture was refused"}
    assert "tool 'x'" not in json.dumps(saved)
    refusals = [line for line in audit(tmp_path) if line["result"] == "REFUSED"]
    assert len(refusals) == 1 and refusals[0]["reason"] == "tool 'x' is not installed"


# --- the pipeline wiring (§6.1, §6.4, §6.5) -------------------------------------------------------

def _slow_discover(_ctx):
    time.sleep(3)                      # the listener's first chunk (CHUNK_S 2) ends and merges inside it
    return StageResult("done")


def test_the_pipeline_starts_the_listener_and_finishes_it_before_analyse(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = listening_guard(tmp_path, monkeypatch, sleep=30)
    ctx = on_ctx(guard, run)
    seen = {}

    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: seen.setdefault("analysed", True) or {})
    started = time.monotonic()
    state = pipeline.run_pipeline(new_state(["discover"]), ctx, {}, {"discover": _slow_discover})
    elapsed = time.monotonic() - started
    assert elapsed < 10 and seen.get("analysed") is True
    assert (run / "listen.json").exists()
    assert state.listen["state"] == "done"
    assert json.loads((run / "run.json").read_text())["listen"] == state.listen
    assert pgids(run) and all(group_dead(pgid) for pgid in pgids(run))


def test_a_listener_failure_leaves_the_stages_alone(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    ctx = on_ctx(guard, run)

    def boom(self, result):
        raise RuntimeError("merge")

    monkeypatch.setattr(listen.Listener, "_merge", boom)
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: {})
    state = pipeline.run_pipeline(new_state(["discover"]), ctx, {}, {"discover": _slow_discover})
    assert state.stages["discover"].state == "done" and state.state == "done"
    assert state.listen["state"] == "failed"
    assert doc(run)["reason"]["id"] == "internal-error"


def test_a_listener_start_that_raises_is_skipped_internal_error(tmp_path, monkeypatch):
    """NIT 1/Mx5: begin() is the one place a start failure is caught; discover still runs, the listener is
    skipped/internal-error and the scan ends done."""
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    ctx = on_ctx(guard, run)

    def boom():
        raise RuntimeError("listen_ready")

    monkeypatch.setattr(guard, "listen_ready", boom)
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: {})
    ran = []
    state = pipeline.run_pipeline(new_state(["discover"]), ctx, {},
                                  {"discover": lambda c: ran.append(1) or StageResult("done")})
    assert ran == [1] and state.stages["discover"].state == "done" and state.state == "done"
    assert state.listen["setting"] is True and state.listen["state"] == "skipped"
    assert state.listen["reason"] == "internal-error"
    saved = doc(run)
    assert saved["state"] == "skipped"
    assert saved["reason"] == {"id": "internal-error", "text": "internal error: RuntimeError"}
    assert not (run / "listen.log").exists()           # no capture ever started


def test_a_refused_thread_start_leaves_the_run_going(tmp_path, monkeypatch):
    """r3 carry (b): Thread.start itself raises (no resources). begin catches it, clears the thread that never ran,
    and finish() (whose join would raise RuntimeError on an unstarted thread) returns cleanly."""
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    ctx = on_ctx(guard, run)
    state = new_state()

    def refuse(_thread):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", refuse)
    listener = listen.begin(state, ctx)
    assert listener.thread is None                     # the never-started thread was cleared
    assert state.listen["setting"] is True and state.listen["state"] == "skipped"
    assert state.listen["reason"] == "internal-error"
    listener.finish()                                  # must not raise
    assert doc(run)["state"] == "skipped"


def test_a_stage_exception_finishes_the_listener_without_the_fixtures_help(tmp_path, monkeypatch):
    """P1: the try/finally is run_pipeline's own. A stage that raises leaves no live non-daemon thread behind, and
    the autouse fixture's teardown call is not what ends it."""
    run = run_dir(tmp_path)
    guard, _ = listening_guard(tmp_path, monkeypatch, sleep=30)
    ctx = on_ctx(guard, run)
    captured = {}
    real = listen.begin

    def begin(state, ctx):
        listener = real(state, ctx)
        captured["listener"] = listener
        return listener

    monkeypatch.setattr(listen, "begin", begin)

    def boom(*_a, **_k):
        raise RuntimeError("stage crashed")

    monkeypatch.setattr(pipeline, "_stages", boom)
    state = new_state(["discover"])
    with pytest.raises(RuntimeError):
        pipeline.run_pipeline(state, ctx, {}, {})
    listener = captured["listener"]
    assert listener.thread is not None and not listener.thread.is_alive()
    assert state.listen["state"] == "done"


def test_a_failed_hand_off_through_the_pipeline_pauses_the_listener(tmp_path, monkeypatch):
    """P2: the hand-off's failure is told to the listener by _stages, not by a test calling handoff_done; the vulns
    step after the loop leaves the thread time to see it and record paused."""
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)
    ctx = on_ctx(guard, run)
    captured = {}
    real = listen.begin

    def begin(state, ctx):
        listener = real(state, ctx)
        captured["listener"] = listener
        return listener

    monkeypatch.setattr(listen, "begin", begin)
    monkeypatch.setattr(pipeline, "_hand_off", lambda *a, **k: "the hand-off did not complete")
    monkeypatch.setattr(pipeline, "_vulns_stage", lambda *a, **k: time.sleep(3))
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: {})
    state = pipeline.run_pipeline(new_state(["discover", "ports", "vulns"]), ctx, {},
                                  {"discover": lambda c: StageResult("done"),
                                   "ports": lambda c: StageResult("done")})
    assert captured["listener"]._paused is True
    assert state.listen["state"] == "paused" and state.listen["reason"] == "paused"
    assert doc(run)["reason"] == {"id": "paused", "text": "paused: the hand-off did not complete"}


def test_a_seen_only_device_is_added_to_no_target_and_leaves_hosts_json_alone(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    (run / "hosts.json").write_text('[]\n')
    before = (run / "hosts.json").read_bytes()
    guard, _ = listening_guard(tmp_path, monkeypatch, raw=pcap(frame_set()))
    ctx = on_ctx(guard, run)
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: {})
    state = pipeline.run_pipeline(new_state(["discover"]), ctx, {}, {"discover": _slow_discover})
    assert (run / "hosts.json").read_bytes() == before
    saved = json.loads((run / "run.json").read_text())
    assert saved["targets"] is None and state.targets is None
    assert "192.0.2.99" in {row["ip"] for row in doc(run)["devices"]}
    assert files_with_text(run, [b"192.0.2.99"]) == [run / "listen.json"]


# --- cli wiring (r2 nit 7) and the run schema ---------------------------------------------------

def test_scan_listen_setup_fails_closed_never_raises():
    iface, dev, src, rng = "eth0", "eth0", "192.0.2.10", "192.0.2.0/24"
    addrs = ("2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n")
    scope = make_scope([rng])

    def refuse():
        raise OSError("ip is gone")

    from scanengine.cli import _scan_listen_setup
    assert _scan_listen_setup(SITE_OFF, src, dev, rng, scope, {"192.0.2.10"}, (), (),
                              read_addrs=refuse) == (None, None)
    setup, skip = _scan_listen_setup(SITE_ON, src, dev, rng, scope, {"192.0.2.10"}, (), (),
                                     read_addrs=refuse)
    assert setup is None and skip == ("filter", "listen filter check failed")
    setup, skip = _scan_listen_setup(SITE_ON, src, dev, rng, scope, {"192.0.2.10"}, (), (),
                                     read_addrs=lambda: addrs)
    assert skip is None and setup.iface == iface and str(setup.link_net) == rng
    assert setup.targets and all(ipaddress.IPv4Address(t) in setup.link_net for t in setup.targets)
    assert "192.0.2.10" not in setup.targets and "192.0.2.255" not in setup.targets
    assert setup.local_ips == frozenset({"192.0.2.10"})
    assert _scan_listen_setup(SITE_ON, src, "eth9", rng, scope, {"192.0.2.10"}, (), (),
                              read_addrs=lambda: addrs) == (None, ("no-link", "no Ethernet scan link to listen on"))
    assert _scan_listen_setup(SITE_ON, None, None, rng, scope, {"192.0.2.10"}, (), (),
                              read_addrs=lambda: addrs) == (None, ("no-link", "no Ethernet scan link to listen on"))


def test_site_yml_listen_is_a_strict_off_by_default_switch(tmp_path):
    f = tmp_path / "site.yml"
    assert _listen_read(None, f, "") is False
    assert _listen_read(True, f, "listen: true\n") is True
    assert _listen_read(False, f, "listen: false\n") is False
    for value, text in (("yes", 'listen: "yes"\n'), (1, "listen: 1\n"), (True, "listen: true\nlisten: true\n")):
        with pytest.raises(SiteError):
            _listen_read(value, f, text)


def test_the_run_schema_is_one_nine_and_keeps_the_listen_summary(tmp_path):
    # listen arrived in 1.8 (NEXT 495); NEXT 343 T8 appended its fragile fields as 1.9 and NEXT 624c2 self_fix as 1.10
    assert RUN_SCHEMA == "1.10"
    state = new_state()
    state.listen = {"setting": False, "state": "off", "reason": None, "devices": 0, "chunks": 0}
    state.save(tmp_path)
    assert RunState.load(tmp_path).listen == state.listen
    assert json.loads((tmp_path / "run.json").read_text())["schema_version"] == "1.10"


# --- no capture outlives the engine (§6.6) -------------------------------------------------------

def test_kill_listen_left_kills_a_live_capture_and_audits_once(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    holder = {}

    def run():
        holder["out"] = guard.listen_chunk(lambda fd: 0, threading.Event())

    thread = threading.Thread(target=run)
    thread.start()
    assert wait_for(lambda: pgids(tmp_path / "run"), timeout=15)
    pgid = pgids(tmp_path / "run")[0]
    guard.kill_listen_left()
    thread.join(20)
    assert group_dead(pgid)
    assert [l["result"] for l in audit(tmp_path) if l["result"] == "LISTEN-LEFT"] == ["LISTEN-LEFT"]
    before = len(audit(tmp_path))
    guard.kill_listen_left()                           # nothing live: no second line
    assert len(audit(tmp_path)) == before


# --- test 10: no names anywhere -----------------------------------------------------------------

def test_no_name_a_device_announced_reaches_a_file_the_audit_or_the_output(tmp_path, monkeypatch, capsys):
    run = run_dir(tmp_path)
    guard, _ = listening_guard(tmp_path, monkeypatch, raw=pcap(frame_set()))
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: count(run, "run") >= 1, timeout=15)
    listener.finish()
    saved = doc(run)
    assert {row["ip"] for row in saved["devices"]} >= {"192.0.2.5", "192.0.2.7"}
    needles = [PHONE.encode(), DESKTOP.encode(), TXT_MODEL.encode()]
    assert files_with_text(run, needles) == []
    assert PHONE not in (tmp_path / "audit.jsonl").read_text()
    out, err = capsys.readouterr()
    assert all(name not in out + err for name in (PHONE, DESKTOP, TXT_MODEL))
    assert (run / "listen.log").exists() and not any(n in (run / "listen.log").read_bytes() for n in needles)


def test_a_decode_exception_leaves_only_its_type_name(tmp_path, monkeypatch):
    run = run_dir(tmp_path)
    guard, _ = ready_guard(tmp_path, monkeypatch)

    def boom(fd, **kwargs):
        raise ValueError(f"{PHONE} {DESKTOP}")

    monkeypatch.setattr(listendecode, "decode_fd", boom)
    state = new_state()
    listener = listen.begin(state, on_ctx(guard, run))
    assert wait_for(lambda: count(run, "decode_failed") >= 1, timeout=15)
    listener.finish()
    saved = doc(run)
    assert saved["chunks"]["decode_failed"] >= 1
    lines = [l for l in audit(tmp_path) if l["result"] == "LISTEN-DECODE-FAILED"]
    assert lines and all(line["reason"] == "ValueError" for line in lines)
    assert PHONE not in (tmp_path / "audit.jsonl").read_text()
    assert files_with_text(run, [PHONE.encode(), DESKTOP.encode()]) == []
