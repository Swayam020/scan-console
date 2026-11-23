"""Synthetic 1,000-device schedule (scan-speed Task 14, spec 8 last bullet): the real engine (guard,
budget, stages, pipeline) runs the `standard` profile under the `scale` preset against fake tool
binaries that sleep a thousandth of the time the real tools measured. No network, no real scanner.

The fake tools (fake_tools.py) append `family start end ips tag` to FAKE_LOG for every call (and for
every testssl child of a mass call): ground truth, written by the tool process itself, that the
guard's own audit lines are checked against.

TODO(pen, after Task 13 merges): cross-check Task 13's `estimate_s` per stage (scanengine/estimate.py,
counts `estimate_s`/`actual_s`) against this run's FAKE_LOG per-stage spans, x1000.
"""
import heapq
import json
import os
import time
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_tools import (SCALE_FACTOR, TOOL_NAMES, FakeNetwork, fake_env, read_fake_log,
                        write_tools)
from helpers import make_scope, pass_tree
from scanengine.auditlog import AUDIT
from scanengine.budget import FAMILY
from scanengine.engagement import load_profiles
from scanengine.grammar import Ctx
from scanengine.guard import Guard
from scanengine.intensity import SCALE, slots_of
from scanengine.pipeline import STAGE_ORDER, run_pipeline
from scanengine.resolve import Target
from scanengine.run import RunState, StageState
from scanengine.stages import StageContext
from scanengine.scope import NameMap
from scanengine.tools import ToolInfo

pytestmark = pytest.mark.slow

CONFIG = Path(__file__).resolve().parents[2] / "config"
TWO_HOURS_S = 2 * 3600
# section 6.7 row "rest" (smb, ssh, vulns, analyse, report): about 3 min at 1,000 devices. ESTIMATE, not
# simulated by a fake tool (smb/ssh tools are not installed here); added to the path as a constant.
REST_S = 3 * 60
# Sensitivity (printed, never asserted): the estimates of fake_tools.TIMING at other plausible values.
VERSIONS_90 = 90 / 60                              # versions 90 s per host instead of 60 (section 6.7)
PASS_B_TODAY = 3858 / (3700 - 2726)                # pass B at today's ~3,858 requests per service (section 3)
TESTSSL_90 = 90 / 60                               # testssl 90 s per target instead of 60 (section 4)


class Run:
    """One whole `standard` run on the fake tools: what the tests below read."""

    def __init__(self, tmp_path: Path, monkeypatch, scale: float):
        self.net = FakeNetwork.build()
        self.root = tmp_path
        self.run_dir = tmp_path / "runs" / "site" / "20261120_000000"
        self.run_dir.mkdir(parents=True)
        self.audit = tmp_path / "runs" / "site" / AUDIT
        self.tool_paths = write_tools(tmp_path / "fake-bin", self.net)
        self.log = tmp_path / f"fake-{scale}.log"
        empty_path = tmp_path / "empty-path"                 # no real scanner can be found by name
        empty_path.mkdir()
        monkeypatch.setenv("PATH", str(empty_path))
        fake_env(monkeypatch, self.log, tmp_path / "fake-bin" / "net.json", scale)
        templates = pass_tree(tmp_path / "templates")
        names = NameMap(tuple(self.net.names.items()))
        scope = make_scope([self.net.range], deny=[], fragile=[self.net.fragile_range]).with_names(names)
        guard = Guard(Ctx(scope, self.run_dir, templates, names), self.audit, self.tool_paths,
                      intensity=SCALE)
        profile = load_profiles(CONFIG / "profiles.yml")["standard"]
        tools = {n: ToolInfo(n, p, False, "0", None) for n, p in self.tool_paths.items()
                 if n in TOOL_NAMES}                       # nxc, ssh-audit, ping, arp-scan: not installed
        ctx = StageContext(
            run_dir=self.run_dir, target_range=self.net.range, scope=scope, guard=guard,
            profile=profile, local_ips={self.net.scanner}, read_neigh=lambda: "",
            started="2026-11-20T00:00:00+05:30", scanner_ip=self.net.scanner, config_dir=CONFIG,
            tools=tools, intensity=SCALE, templates_dir=templates, profile_name="standard",
            run_label=self.net.range, targets=tuple(
                Target(n, a, (), "2026-11-20T00:00:00+05:30") for n, a in self.net.names.items()))
        state = RunState(id=self.run_dir.name, range=self.net.range, profile="standard",
                         started=ctx.started, scanner_ip=self.net.scanner, privileged=False,
                         stages={s: StageState() for s in STAGE_ORDER if s in profile["stages"]}
                         | {"analyse": StageState()})
        t0 = time.monotonic()
        self.state = run_pipeline(state, ctx, {})
        self.wall = time.monotonic() - t0
        self.calls = read_fake_log(self.log)
        self.audit_lines = [json.loads(line) for line in self.audit.read_text().splitlines()]


@pytest.fixture(scope="module")
def scaled(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    try:
        yield Run(tmp_path_factory.mktemp("scaled"), mp, SCALE_FACTOR)
    finally:
        mp.undo()


@pytest.fixture(scope="module")
def overhead(tmp_path_factory):
    """The same run with every sleep zero: what process start-up and the engine cost by themselves."""
    mp = pytest.MonkeyPatch()
    try:
        yield Run(tmp_path_factory.mktemp("zero"), mp, 0.0)
    finally:
        mp.undo()


def peak(intervals: list[tuple[float, float]]) -> int:
    events = sorted([(s, 1) for s, _ in intervals] + [(e, -1) for _, e in intervals],
                    key=lambda ev: (ev[0], ev[1]))          # an end before a start at the same instant
    live = best = 0
    for _, step in events:
        live += step
        best = max(best, live)
    return best


def test_synthetic_network_has_the_spec_4_mix(scaled):
    net = scaled.net
    assert len(net.live) == 1000
    assert all(ip.startswith(("198.18.0.", "198.18.1.", "198.18.2.", "198.18.3.")) for ip in net.live)
    assert 680 <= len(net.naabu) <= 720                   # ~700 with open ports
    assert 410 <= len(net.version_targets()) <= 450       # ~430 version targets
    assert 235 <= net.web_services() <= 265               # ~250 web services
    assert 270 <= net.tls_targets() <= 310                # ~290 TLS targets
    assert len(net.names.items()) == 4 and len(set(a for ads in net.names.values() for a in ads)) == 3
    assert len(net.fragile_live) == 14               # network gear


def test_tools_are_fakes_inside_tmp_path(scaled):
    assert set(scaled.tool_paths) == {*TOOL_NAMES, "testssl-mass"}
    for path in scaled.tool_paths.values():
        assert Path(path).resolve().is_relative_to(scaled.root.resolve())
        assert open(path).readline().rstrip().endswith(" -I")


def test_full_standard_pipeline_under_scale_ends_done(scaled):
    stages = {n: s.state for n, s in scaled.state.stages.items()}
    assert scaled.state.state == "done", stages
    for name in ("discover", "ports", "versions", "web", "tls", "analyse"):
        assert stages[name] == "done", (name, scaled.state.stages[name].reason)
    assert all(stages[n] == "skipped" for n in ("smb", "ssh", "wazuh"))     # no nxc/ssh-audit/SIEM here
    assert not [ln for ln in scaled.audit_lines if ln["result"] == "REFUSED"]
    counts = {n: s.counts for n, s in scaled.state.stages.items()}
    assert counts["discover"]["live"] == 1000
    assert counts["versions"]["probed"] == len(scaled.net.version_targets()) - len(scaled.net.fragile_live)
    assert counts["tls"]["checked"] == counts["tls"]["targets"] > 0 and counts["tls"]["failed"] == 0


def test_peak_concurrent_calls_per_family_within_slots(scaled):
    by_family = defaultdict(list)
    for call in scaled.calls:
        by_family[call.family].append((call.start, call.end))
    for family, spans in by_family.items():
        if family == "testssl":           # the log holds the mass call's children: checked below
            continue
        slots = slots_of(SCALE, family) if family in ("nuclei", "nmap", "naabu") else 1
        assert peak(spans) <= slots, (family, peak(spans), slots)
    assert peak(by_family["nuclei"]) > 1 and peak(by_family["nmap"]) > 1     # it really ran in parallel
    # the guard's own lines agree: slot index and concurrency never past the family's slots
    for line in scaled.audit_lines:
        if line["result"] != "ALLOWED" or "slot" not in line:
            continue
        family = FAMILY.get(line["tool"], line["tool"])
        slots = slots_of(SCALE, family) if family in ("nuclei", "nmap", "testssl", "naabu") else 1
        assert line["slot"] < slots and line["concurrent"] <= slots, line
    # and the budget really filled: the guard saw every nmap and nuclei slot busy at once
    for tool in ("nmap", "nuclei"):
        seen = max(ln["concurrent"] for ln in scaled.audit_lines if ln["tool"] == tool and "concurrent" in ln)
        assert seen == slots_of(SCALE, tool), (tool, seen)
    # testssl (S1): the guard runs one testssl-mass call at a time (every ALLOWED line above has
    # slot 0, concurrent 1); its children are what the log holds, and they ran side by side
    assert slots_of(SCALE, "testssl") == 1
    assert {(ln["slot"], ln["concurrent"]) for ln in scaled.audit_lines
            if ln["result"] == "ALLOWED" and ln["tool"] == "testssl-mass"} == {(0, 1)}
    assert len(by_family["testssl"]) >= 250
    assert peak(by_family["testssl"]) == SCALE.tls_parallel, peak(by_family["testssl"])


def test_observed_concurrency_equals_the_configured_widths(scaled):
    width = observed_widths(scaled)
    assert width["confirm"] == SCALE.versions_parallel, width
    assert width["versions"] == SCALE.versions_parallel, width
    assert width["web"] == SCALE.web_devices_parallel, width
    assert width["tls"] == SCALE.tls_parallel, width


def test_every_testssl_call_is_on_the_path(scaled):
    tags = [c.tag for c in scaled.calls if c.family == "testssl"]
    in_rounds = tls_round_tags(scaled)
    serial = [t for t in tags if t not in in_rounds]
    assert len(tags) == len(in_rounds) + len(serial) and in_rounds <= set(tags)
    assert sorted(serial) == sorted(t for t in tags if t.split("_")[0].endswith(".example.com")) and len(serial) == 3
    # the path counts them: dropping them from the calls shortens the tls stage by exactly their sum
    rest = SimpleNamespace(calls=[c for c in scaled.calls if c.tag not in serial],
                           run_dir=scaled.run_dir, audit_lines=scaled.audit_lines)
    gap = stage_paths(scaled)["tls"] - stage_paths(rest)["tls"]
    assert gap == pytest.approx(sum(c.sim for c in scaled.calls if c.tag in serial)) and gap > 0


def test_no_ip_in_two_calls_of_one_family_at_once(scaled):
    by_key = defaultdict(list)
    for call in scaled.calls:
        for ip in call.ips:
            by_key[(call.family, ip)].append((call.start, call.end, call.tag))
    for (family, ip), spans in by_key.items():
        spans.sort()
        for (s1, e1, t1), (s2, e2, t2) in zip(spans, spans[1:]):
            assert e1 <= s2, f"{family} {ip}: {t1} [{s1}, {e1}] overlaps {t2} [{s2}, {e2}]"
    assert max(len(spans) for spans in by_key.values()) >= 3     # a name-sharing device had several calls


def test_exclusive_nmap_calls_never_overlap_another_nmap_call(scaled):
    exclusive_tags = {Path(ln["args"][ln["args"].index("-oX") + 1]).name
                      for ln in scaled.audit_lines
                      if ln["tool"] == "nmap" and ln.get("exclusive") and ln["result"] == "ALLOWED"}
    assert "discover.xml" in exclusive_tags
    nmap = [c for c in scaled.calls if c.family == "nmap"]
    for lone in (c for c in nmap if Path(c.tag).name in exclusive_tags):
        for other in nmap:
            if other is not lone:
                assert other.end <= lone.start or other.start >= lone.end, (lone.tag, other.tag)


def test_no_version_web_or_tls_call_names_a_fragile_host(scaled):
    fragile = set(scaled.net.fragile_live)
    checked = 0
    for call in scaled.calls:
        if call.tag.startswith("versions/") or call.family in ("nuclei", "httpx", "testssl"):
            assert not fragile & set(call.ips), (call.family, call.tag)
            checked += 1
    assert checked > 500
    ports_json = json.loads((scaled.run_dir / "ports.json").read_text())
    assert fragile <= set(ports_json) and all(ports_json[ip] for ip in fragile)    # open ports, so there was a reason to
    # and the audit lines say the same
    for line in scaled.audit_lines:
        if line["result"] == "ALLOWED" and (line["tool"] in ("nuclei", "httpx", "testssl", "testssl-mass")
                                            or (line["tool"] == "nmap" and "-sV" in line["args"])):
            assert not fragile & set(line["targets"]), line


def replay(jobs: list[float], workers: int) -> float:
    """The length of the greedy list schedule of `jobs` (durations, in dispatch order) on `workers`."""
    free = [0.0] * workers
    heapq.heapify(free)
    for duration in jobs:
        heapq.heappush(free, heapq.heappop(free) + duration)
    return max(free, default=0.0)


def tls_round_tags(run: "Run") -> set[str]:
    return {Path(tok).name for path in (run.run_dir / "tls").glob("targets-round-*.txt")
            for line in path.read_text().splitlines() for tok in line.split(" ") if tok.endswith(".json")}


def observed_widths(run: "Run") -> dict[str, int]:
    """The most calls of each stage seen at once. nmap and nuclei: the guard's own `concurrent` count
    on its audit lines (the family's busy slots when the call started). The fake log's start/end
    overlap cannot give it: a call sleeps a millisecond and the engine dispatches slower than that,
    so calls that overlap on the VM do not overlap here (3 of 16 confirm calls seen at once).
    testssl: the children are threads of one fake process, so their log spans do overlap."""
    def guard_max(pick):
        return max(ln["concurrent"] for ln in run.audit_lines
                   if ln["result"] == "ALLOWED" and "concurrent" in ln and pick(ln))
    nmap = lambda ln: ln["tool"] == "nmap" and not ln.get("exclusive")      # noqa: E731
    sv = lambda ln: "-sV" in ln["args"]                                     # noqa: E731
    return {"confirm": guard_max(lambda ln: nmap(ln) and not sv(ln)),
            "versions": guard_max(lambda ln: nmap(ln) and sv(ln)),
            "web": guard_max(lambda ln: ln["tool"] == "nuclei"),
            "tls": peak([(c.start, c.end) for c in run.calls if c.family == "testssl"])}


def stage_paths(run: "Run", stretch=lambda c: 1.0) -> dict[str, float]:
    """Each stage's simulated length in seconds: the measured call durations replayed
    through an ideal schedule of the guard's own limits.

    Each tool logs the simulated seconds of its call (FAKE_LOG `sim`, before SCALE_FACTOR; its start/end
    stamps carry a millisecond of sleep jitter under load, which x1000 is a second). The raw
    wall cannot be scaled: the engine's own work (vetting each call three times, spawning hundreds of
    processes) is not simulated time, it is most of the run on the VM, and the sleeps hide behind it
    (calls are dispatched slower than they sleep). So each stage's calls are replayed in the order they
    started on as many workers as the family has slots: a device's nuclei calls are one job (one
    after another), a mass testssl round is a barrier (rounds replayed one after another), discover
    is exclusive. Stages run one after another, so the run's path is the sum. The widths used are the
    ones the fake tools were seen to reach (test_observed_concurrency_equals_the_configured_widths
    asserts them equal to the config). `stretch(call)` multiplies a call's duration (sensitivity runs).
    Every testssl call is counted: those in a round are replayed with the round's width, the rest (a
    name target runs on its own, outside any mass round) are added serially. `rest` is REST_S."""
    calls = sorted(run.calls, key=lambda c: c.start)
    dur = lambda c: c.sim * stretch(c)                                # noqa: E731
    width = observed_widths(run)
    chains: dict[str, float] = {}
    for c in calls:
        if c.family == "nuclei":
            chains[c.ips[0]] = chains.get(c.ips[0], 0.0) + dur(c)     # insertion order = first start
    by_tag = {c.tag: dur(c) for c in calls if c.family == "testssl"}
    rounds = [[by_tag[Path(tok).name] for line in path.read_text().splitlines()
               for tok in line.split(" ") if tok.endswith(".json")]
              for path in sorted((run.run_dir / "tls").glob("targets-round-*.txt"))]
    in_rounds = tls_round_tags(run)
    serial_tls = sum(d for tag, d in by_tag.items() if tag not in in_rounds)
    return {
        "discover": sum(dur(c) for c in calls if c.tag == "discover.xml"),
        "naabu": sum(dur(c) for c in calls if c.family == "naabu"),        # one slot: in turn
        "confirm": replay([dur(c) for c in calls if c.tag.startswith("ports/")], width["confirm"]),
        "versions": replay([dur(c) for c in calls if c.tag.startswith("versions/")], width["versions"]),
        "web": (sum(dur(c) for c in calls if c.family == "httpx")
                + replay(list(chains.values()), width["web"])),
        "tls": sum(replay(r, width["tls"]) for r in rounds) + serial_tls,
        "rest": REST_S,
    }


def test_scaled_wall_time_x1000_is_under_two_hours(scaled):
    parts = stage_paths(scaled)
    simulated_s = sum(parts.values())
    print(f"\nraw wall {scaled.wall:.1f} s; simulated path = {simulated_s / 60:.1f} min: "
          + ", ".join(f"{n} {s / 60:.1f}" for n, s in parts.items())
          + f"; start-up and engine overhead (raw wall minus the path x {SCALE_FACTOR}) {scaled.wall - simulated_s * SCALE_FACTOR:.1f} s")
    assert all(s > 0 for s in parts.values())          # a real schedule: every stage has time (the simulated ones made calls; "rest" is the constant)
    assert simulated_s < TWO_HOURS_S
    # sensitivity: ESTIMATES moved to other plausible values. Printed, NOT asserted.
    cases = {
        "as built (versions 60 s/host, pass B 974, testssl 60 s)": lambda c: 1.0,
        "versions 90 s/host": lambda c: VERSIONS_90 if c.tag.startswith("versions/") else 1.0,
        "pass B today ~3,858 req/service, only on the devices with tech (not all web devices)":
            lambda c: PASS_B_TODAY if c.family == "nuclei" and c.tag.endswith("-b.jsonl") else 1.0,
        "testssl 90 s": lambda c: TESTSSL_90 if c.family == "testssl" else 1.0,
        "all three (pass B only on the devices with tech)": lambda c: (VERSIONS_90 if c.tag.startswith("versions/") else
                                PASS_B_TODAY if c.family == "nuclei" and c.tag.endswith("-b.jsonl") else
                                TESTSSL_90 if c.family == "testssl" else 1.0),
    }
    lines = ["| case | " + " | ".join(parts) + " | total min |", "|---|" + "---|" * (len(parts) + 1)]
    for name, fn in cases.items():
        p = stage_paths(scaled, fn)
        lines.append(f"| {name} | " + " | ".join(f"{v / 60:.1f}" for v in p.values())
                     + f" | {sum(p.values()) / 60:.1f} |")
    print("\nSENSITIVITY (minutes, not asserted)\n" + "\n".join(lines))


@pytest.mark.skipif(not os.environ.get("SCALE_MEASURE_OVERHEAD"),
                    reason="set SCALE_MEASURE_OVERHEAD=1: a second, zero-sleep run (about 70 s)")
def test_zero_sleep_run_measures_the_unscaled_overhead(overhead, scaled):
    simulated_s = sum(stage_paths(scaled).values())
    print(f"\nraw wall {scaled.wall:.1f} s, zero-sleep overhead {overhead.wall:.1f} s, "
          f"scaled (raw - overhead) x1000 = {(scaled.wall - overhead.wall) * 1000 / 60:.1f} min "
          f"(a lower bound only: the sleeps overlap the engine's dispatch); simulated path {simulated_s / 60:.1f} min")
    assert overhead.state.state == "done"
