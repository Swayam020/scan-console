"""NEXT 513: the vulns stage's own time, and one inventory build per run.

The vulns stage used to run with no estimate, no `actual_s` and no "Stage times" row: `_vulns_stage`
rebuilt `inventory.build` + `samehost.merge`, then `analyse` built the same inventory again. Now the
stage records `estimate_s`, `actual_s` and the split (`inventory_build_s` vs `lookup_s`), and the
pipeline reuses the vulns stage's built list in analyse. Local KB only: no probe, no scope or fragile
decision changes. The pre-Start / authorisation figures are untouched: the new model is read only
from run.json's stage counts.

Synthetic RFC 5737 data only; the clock is injected (no real waits, no load).
"""
import json
import shutil
from pathlib import Path

from helpers import make_ctx
from test_inventory import port, write_run
from test_next401_same_ssh_key import KEY, SCOPE, audit
from vuln_fixture import build_store

from scanengine import cdn, cli, inventory, pipeline, prestart, samehost, vulns
from scanengine.analyse import analyse
from scanengine.estimate import estimate
from scanengine.intensity import DEFAULT_INTENSITY, SCALE
from scanengine.run import RunState, StageState
from scanengine.scopeprop import Network

CONFIG = Path(__file__).resolve().parents[1] / "config"
T0 = "2026-11-12T14:50:00+05:30"
T100 = "2026-11-12T14:51:40+05:30"          # 100 s later


def _config(run: Path) -> Path:
    """analyse's config dir: the committed rules/cdn tables, copied like the other pipeline tests."""
    for name in ("rules.yml", "cdn.yml"):
        shutil.copy(CONFIG / name, run / name)
    return run


def _new_state(stages=("vulns",)):
    return RunState(id="20261112_145000", range="192.0.2.0/24", profile="standard",
                    started=T0, scanner_ip="192.0.2.6", privileged=False,
                    stages={s: StageState() for s in [*stages, "analyse"]})


def _vulns_run(tmp_path: Path) -> Path:
    """A run folder with one device, a KB on disk and a merged two-address device (NEXT 401)."""
    run = tmp_path / "run"
    run.mkdir(parents=True)
    _config(run)
    hosts = [{"ip": "192.0.2.11", "mac": "00:11:22:00:00:01", "seen_by": "tcp"},
             {"ip": "192.0.2.69", "mac": "00:11:22:00:00:02", "seen_by": "tcp"}]
    versions = {ip: {"ports": [port(22, "ssh", "OpenSSH 9.6p1", sha1="d1"),
                                port(443, "https", "nginx 1.24.0",
                                     scripts={"ssl-cert": "Subject: commonName=dash.example.com"},
                                     sha1="d1")],
                     "hostscripts": {}} for ip in ("192.0.2.11", "192.0.2.69")}
    write_run(run, hosts, versions)
    (run / "ssh.json").write_text(json.dumps({ip: audit(KEY) for ip in ("192.0.2.11", "192.0.2.69")}))
    (run / "run.json").write_text(json.dumps({"started": T0, "auto_fragile": {},
                                              "stages": {"ports": {"state": "done", "counts": {}}}}))
    (run / "vulns.json").write_text(json.dumps({"knowledge_base": {"line": "synthetic"},
                                                "vulns": [], "ruled_out": []}))
    return run


# --- the estimate model ---------------------------------------------------------------------------------

def test_vulns_has_an_estimate_model():
    assert "vulns" in __import__("scanengine.estimate", fromlist=["_MODELS"])._MODELS
    # NEXT 641b: recalibrated from 7 Dec office runs (run A: 10s, run B: 11s) → 10s base + 0.2s/host
    assert estimate("vulns", {"with_open": 62}, SCALE) == 23  # ceil(10 + 62*0.2) = ceil(22.4)
    assert estimate("vulns", {"with_open": 0}, SCALE) >= 1   # KB open + build still costs
    assert estimate("vulns", {}, SCALE) is None             # no upstream count: no estimate
    assert estimate("vulns", {"with_open": 54}, SCALE) == estimate("vulns", {"with_open": 54},
                                                                     __import__("scanengine.intensity",
                                                                                fromlist=["TODAY"]).TODAY)


def test_the_pipeline_records_the_vulns_estimate_at_start():
    state = _new_state()
    state.stages["ports"] = StageState("done", counts={"with_open": 54})
    assert pipeline._counts_in("vulns", state, make_ctx(Path("/nonexistent"), intensity=SCALE)) == {
        "with_open": 54, "basis": "share"}
    assert estimate("vulns", pipeline._counts_in("vulns", state, make_ctx(Path("/nonexistent"),
                                                                           intensity=SCALE)), SCALE) > 0


def test_the_vulns_estimate_skips_fragile_hosts_with_open_ports(tmp_path):
    """Review minor 3: a fragile host gets no version probe, so it has no service to match."""
    from helpers import make_scope
    run = tmp_path / "run"
    run.mkdir()
    ports = {"192.0.2.11": [{"port": 22, "proto": "tcp", "service": "ssh"}],
             "192.0.2.69": [{"port": 443, "proto": "tcp", "service": "https"}]}
    (run / "ports.json").write_text(json.dumps(ports))
    state = _new_state()
    state.stages["ports"] = StageState("done", counts={"with_open": 2})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.69/32"])
    got = pipeline._counts_in("vulns", state, make_ctx(run, scope=scope, intensity=SCALE))
    assert got == {"with_open": 1, "basis": "exact"}
    assert estimate("vulns", got, SCALE) == 11  # NEXT 641b: ceil(10 + 1*0.2) = 11
    # an unconfirmed-only fragile host is not counted either; a non-fragile one still is
    ports["192.0.2.69"] = [{"port": 443, "proto": "tcp", "unconfirmed": True}]
    (run / "ports.json").write_text(json.dumps(ports))
    assert pipeline._counts_in("vulns", state, make_ctx(run, scope=scope, intensity=SCALE)) == {
        "with_open": 1, "basis": "exact"}


def test_the_vulns_estimate_share_fallback_subtracts_the_versions_fragile_count(tmp_path):
    """No readable ports.json: ports' recorded with_open, less versions' fragile_skipped."""
    state = _new_state()
    state.stages["ports"] = StageState("done", counts={"with_open": 10})
    state.stages["versions"] = StageState("done", counts={"probed": 7, "fragile_skipped": 3})
    got = pipeline._counts_in("vulns", state, make_ctx(tmp_path, intensity=SCALE))
    assert got == {"with_open": 7, "basis": "share"}
    assert estimate("vulns", got, SCALE) == 12  # NEXT 641b: ceil(10 + 7*0.2) = ceil(11.4)
    # no versions count: the recorded total stands (no cheap fragile split)
    state.stages["versions"] = StageState("skipped")
    assert pipeline._counts_in("vulns", state, make_ctx(tmp_path, intensity=SCALE)) == {
        "with_open": 10, "basis": "share"}


def test_the_vulns_estimate_never_enters_the_time_budget():
    assert "vulns" not in pipeline.BUDGET_STAGES and "vulns" not in pipeline.BUDGET_COUNTED


def test_no_ports_stage_or_count_means_no_vulns_estimate():
    state = _new_state()
    assert pipeline._counts_in("vulns", state, make_ctx(Path("/nonexistent"), intensity=SCALE)) == {}
    state.stages["ports"] = StageState("skipped", counts={"with_open": 54})
    assert pipeline._counts_in("vulns", state, make_ctx(Path("/nonexistent"), intensity=SCALE)) == {}


def test_the_vulns_stage_without_a_ports_stage_has_an_actual_but_no_estimate(tmp_path, monkeypatch):
    run = _vulns_run(tmp_path)
    (run / "ports.json").unlink()                     # no count to estimate from
    state = _new_state()
    clock = iter([T0, T100])
    monkeypatch.setattr(pipeline, "now_iso", lambda: next(clock))
    monkeypatch.setattr(pipeline.vulns, "run_vulns", lambda *a, **k: vulns.VulnsResult("skipped", "no KB"))
    pipeline._vulns_stage(state, make_ctx(run, scope=SCOPE), {})
    counts = state.stages["vulns"].counts
    assert "estimate_s" not in counts and counts["actual_s"] == 100
    assert counts["inventory_build_s"] >= 0 and counts["lookup_s"] >= 0
    assert state.stages["vulns"].state == "skipped"


# --- the stage's actual and split -----------------------------------------------------------------------

def test_the_vulns_stage_records_actual_estimate_and_split(tmp_path, monkeypatch):
    run = _vulns_run(tmp_path)
    state = _new_state()
    state.stages["ports"] = StageState("done", counts={"with_open": 2})
    clock = iter([T0, T100])
    monkeypatch.setattr(pipeline, "now_iso", lambda: next(clock))
    ticks = iter([10.0, 40.0, 100.0])                     # build 30 s, lookup 60 s; no real wait
    monkeypatch.setattr(pipeline, "_monotonic", lambda: next(ticks))
    monkeypatch.setattr(pipeline.vulns, "run_vulns",
                        lambda *a, **k: vulns.VulnsResult("done", counts={"matches": 0}))
    pipeline._vulns_stage(state, make_ctx(run, scope=SCOPE, intensity=SCALE), {})
    counts = state.stages["vulns"].counts
    assert counts["estimate_s"] == 11 and counts["estimate_basis"] == "exact"   # NEXT 641b: ceil(10 + 2*0.2)
    assert counts["actual_s"] == 100
    assert counts["inventory_build_s"] == 30.0 and counts["lookup_s"] == 60.0
    assert counts["matches"] == 0


def test_the_vulns_stage_records_its_time_on_a_failure(tmp_path, monkeypatch):
    run = _vulns_run(tmp_path)
    state = _new_state()
    clock = iter([T0, T100])
    monkeypatch.setattr(pipeline, "now_iso", lambda: next(clock))
    ticks = iter([1.0, 4.0, 9.0])
    monkeypatch.setattr(pipeline, "_monotonic", lambda: next(ticks))
    monkeypatch.setattr(pipeline.vulns, "run_vulns", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    pipeline._vulns_stage(state, make_ctx(run, scope=SCOPE), {})
    stage = state.stages["vulns"]
    assert stage.state == "failed" and stage.reason.endswith("RuntimeError: boom")
    assert stage.counts["actual_s"] == 100
    assert stage.counts["inventory_build_s"] == 3.0 and stage.counts["lookup_s"] == 5.0


def test_the_vulns_stage_records_a_build_that_fails(tmp_path, monkeypatch):
    """A build that raises attributes its time to the build and still records the stage's times."""
    run = _vulns_run(tmp_path)
    state = _new_state()
    clock = iter([T0, T100])
    monkeypatch.setattr(pipeline, "now_iso", lambda: next(clock))
    ticks = iter([1.0, 6.0])
    monkeypatch.setattr(pipeline, "_monotonic", lambda: next(ticks))
    monkeypatch.setattr(pipeline.inventory, "build",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no build")))
    pipeline._vulns_stage(state, make_ctx(run, scope=SCOPE), {})
    stage = state.stages["vulns"]
    assert stage.state == "failed"
    assert stage.counts["actual_s"] == 100
    assert stage.counts["inventory_build_s"] == 5.0 and stage.counts["lookup_s"] == 0.0


# --- one build per run ----------------------------------------------------------------------------------

def _run_pipeline_once(run: Path, monkeypatch, *, build_fails=False):
    builds, lookups, analyses = [], [], []
    real_build = inventory.build
    real_analyse = pipeline.analyse

    def counted_build(*a, **k):
        builds.append(1)
        if build_fails and len(builds) == 1:
            raise RuntimeError("build failed in the vulns stage")
        return real_build(*a, **k)

    def fake_vulns(run_dir, devices, store_path=None):
        lookups.append(devices)
        return vulns.VulnsResult("done", counts={"matches": 0})

    def spy_analyse(*a, **k):
        analyses.append(k.get("devices"))
        return real_analyse(*a, **k)

    monkeypatch.setattr(pipeline.inventory, "build", counted_build)
    monkeypatch.setattr(pipeline.vulns, "run_vulns", fake_vulns)
    monkeypatch.setattr(pipeline, "analyse", spy_analyse)
    state = pipeline.run_pipeline(_new_state(), make_ctx(run, scope=SCOPE), {})
    return state, builds, lookups, analyses


def test_the_inventory_is_built_once_and_analyse_reuses_the_vulns_list(tmp_path, monkeypatch):
    run = _vulns_run(tmp_path)
    state, builds, lookups, analyses = _run_pipeline_once(run, monkeypatch)
    assert len(builds) == 1, builds                       # vulns builds; analyse does not build again
    assert len(lookups) == 1 and lookups[0] is analyses[0]
    assert [d["ips"] for d in analyses[0]] == [["192.0.2.11", "192.0.2.69"]]
    assert state.stages["analyse"].state == "done"
    assert json.loads((run / "inventory.json").read_text())[0]["ips"] == ["192.0.2.11", "192.0.2.69"]


def test_a_failed_vulns_lookup_still_hands_its_built_list_to_analyse(tmp_path, monkeypatch):
    """The lookup fails after the build: analyse must not pay for the same build twice."""
    run = _vulns_run(tmp_path)
    builds, analyses = [], []
    real_build, real_analyse = inventory.build, pipeline.analyse
    monkeypatch.setattr(pipeline.inventory, "build",
                        lambda *a, **k: builds.append(1) or real_build(*a, **k))
    monkeypatch.setattr(pipeline.vulns, "run_vulns",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("KB exploded")))
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: analyses.append(k.get("devices"))
                        or real_analyse(*a, **k))
    state = pipeline.run_pipeline(_new_state(), make_ctx(run, scope=SCOPE), {})
    assert len(builds) == 1 and analyses[0] is not None
    assert state.stages["vulns"].state == "failed"
    assert state.stages["analyse"].state == "done"


def test_a_failed_build_falls_back_to_analyse_building_as_before(tmp_path, monkeypatch):
    run = _vulns_run(tmp_path)
    state, builds, lookups, analyses = _run_pipeline_once(run, monkeypatch, build_fails=True)
    assert len(builds) == 2                              # the failed vulns build, then analyse's own
    assert lookups == []                                 # no lookup without a build
    assert analyses[0] is None                           # analyse rebuilt it itself
    assert state.stages["vulns"].state == "failed"
    assert state.stages["analyse"].state == "done"


# --- pen condition 1: byte-identical, and attach is idempotent -------------------------------------------

def _outputs(run: Path) -> dict:
    return {name: (run / name).read_bytes() for name in
            ("inventory.json", "findings.json", "diff.json", "rule-stats.json")}


def _copy_as(src: Path, parent: Path) -> Path:
    """The same fixture under another parent, with the same run-folder name: rule-stats records it."""
    twin = parent / src.name
    parent.mkdir()
    shutil.copytree(src, twin)
    return twin


def test_reused_inventory_is_byte_identical_and_never_double_attaches(tmp_path, monkeypatch):
    from scanengine import rulestats
    monkeypatch.setattr(rulestats, "now_iso", lambda: "2026-11-12T14:52:00+05:30")
    src = _vulns_run(tmp_path / "src")
    kb = build_store(tmp_path / "kb.sqlite")
    reused = samehost.merge(inventory.build(src, {}, SCOPE, cdn.load(CONFIG / "cdn.yml")))
    res = vulns.run_vulns(src, reused, kb)               # what the vulns stage does before analyse
    assert res.state == "done"

    a = _copy_as(src, tmp_path / "a")
    b = _copy_as(src, tmp_path / "b")
    c = _copy_as(src, tmp_path / "c")
    analyse(a, a, SCOPE, {}, "192.0.2.0/24", "standard", devices=reused)
    analyse(b, b, SCOPE, {}, "192.0.2.0/24", "standard", devices=reused)   # the same list, attached twice
    analyse(c, c, SCOPE, {}, "192.0.2.0/24", "standard")                  # rebuilds its own

    assert _outputs(a) == _outputs(c)                    # reuse = rebuild, byte for byte
    assert _outputs(a) == _outputs(b)                    # attach did not duplicate rows
    inv = json.loads((a / "inventory.json").read_text())
    assert [d["ips"] for d in inv] == [["192.0.2.11", "192.0.2.69"]]
    assert all("vulns" in d for d in inv)


# --- pen condition 2: pre-Start / authorisation / CLI figures are untouched ----------------------------

def test_prestart_and_cli_estimates_never_ask_for_vulns(monkeypatch):
    calls = []
    real = prestart.estimate.estimate

    def spy(stage, counts_in, intensity):
        calls.append(stage)
        return real(stage, counts_in, intensity)

    monkeypatch.setattr(prestart.estimate, "estimate", spy)
    bound = prestart.ports_bound([("192.0.2.0/24", "192.0.2.10", 253)], deny=(),
                                 intensity=DEFAULT_INTENSITY, ports_extra=(), site_rules=None, naabu=True)
    network = Network(cidr="192.0.2.0/24", iface="eth0", scanner_ip="192.0.2.10",
                      gateway_ip="192.0.2.1", gateway_mac="00:00:5e:00:53:01", address_count=253,
                      no_gateway_reason=None)
    keys = cli._estimate_keys([network], None)
    assert set(calls) == {"discover", "ports"}           # no vulns in any pre-Start figure
    assert set(bound) == {"ports_estimate_targets", "ports_estimate_profile", "ports_estimate_basis",
                          "ports_estimate_max_s", "ports_estimate_max", "ports_s_per_device",
                          "ports_estimate_floor"}
    # 340: 82 extra ports (78 + 33060/1716/7680/9993): ceil(253 * (1000 + 82) / 1000 + 253 * 0.25) = ceil(336.996)
    assert bound["ports_estimate_max_s"] == 337 and bound["ports_estimate_targets"] == 253
    assert keys["discover_estimate_s"] == 39 and keys["discover_estimate"] == "39 s"
    assert keys["ports_estimate_max_s"] == 337 and keys["ports_s_per_device"] == 1


def test_authorisation_screen_never_asks_for_vulns(tmp_path, monkeypatch):
    from test_authorisation import A, make_site, net

    from scanengine import authorisation
    calls = []
    real = authorisation.estimate

    def spy(stage, counts_in, intensity):
        calls.append(stage)
        return real(stage, counts_in, intensity)

    monkeypatch.setattr(authorisation, "estimate", spy)
    sites, _ = tmp_path / "sites", tmp_path / "runs"
    sites.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("SUDO_USER", "operator")
    monkeypatch.setattr(authorisation, "_uid", lambda: 0)
    monkeypatch.setattr("socket.gethostname", lambda: "scanner-1.example.com")
    site = make_site(sites)
    text = "\n".join(authorisation.screen(site, net(**A)))
    assert calls == ["discover"]
    assert "discover estimate: 39 s" in text


# --- what the reader sees -------------------------------------------------------------------------------

def test_the_split_counts_are_internal_and_not_printed():
    # the run page's twin (views.counts_text) went with that page (NEXT 458a); the CLI's stage line and the
    # report's stage table read the same engine counts
    counts = {"inventory_build_s": 12, "lookup_s": 5, "matches": 2, "actual_s": 17, "estimate_s": 20}
    line = cli.stage_line("vulns", StageState("done", counts=counts))
    assert "inventory_build_s" not in line and "lookup_s" not in line
    assert "estimate_s" in line and "actual_s" in line and "matches" in line


def test_the_stage_times_reader_gets_a_vulns_row():
    from scanengine import report
    state = _new_state()
    state.stages["vulns"].state = "done"
    state.stages["vulns"].counts = {"estimate_s": 400, "actual_s": 380}
    rows = {r["name"]: r for r in report._stage_times(state)}
    assert rows["vulns"] == {"name": "vulns", "estimate_s": 400, "actual_s": 380,
                             "estimate": "7 min", "actual": "6 min", "flag": False}