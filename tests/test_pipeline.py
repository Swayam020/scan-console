import json
import shutil
from pathlib import Path

from helpers import FakeGuard, make_ctx, nmap_xml, xhost, xport
from scanengine.grammar import Refused
from scanengine.guard import Stopped
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult, ports

CONFIG = Path(__file__).resolve().parents[1] / "config"


def new_state(stages):
    return RunState(id="20261112_145000", range="192.0.2.0/29", profile="standard",
                    started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                    stages={s: StageState() for s in [*stages, "analyse"]})


def setup(tmp_path):
    run = tmp_path / "20261112_145000"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")   # make_ctx uses run_dir as config_dir
    # what a ports stage that found no live host leaves: the Z0.2 hand-off after `ports` classifies
    # from these, so a stub ports stage's run has something to judge (nothing) and goes on
    (run / "hosts.json").write_text("[]")
    (run / "ports.json").write_text("{}")
    return run


def ok(counts=None):
    return lambda ctx: StageResult("done", counts=counts or {})


def test_runs_in_order_and_records_state(tmp_path):
    run = setup(tmp_path)
    order = []
    registry = {name: (lambda n: lambda ctx: order.append(n) or StageResult("done"))(name)
                for name in ("discover", "ports", "wazuh")}
    state = run_pipeline(new_state(["wazuh", "discover", "ports"]), make_ctx(run), {}, registry)
    assert order == ["discover", "ports", "wazuh"]
    saved = json.loads((run / "run.json").read_text())
    assert saved["state"] == "done"
    assert {k: v["state"] for k, v in saved["stages"].items()} == {
        "wazuh": "done", "discover": "done", "ports": "done", "analyse": "done"}
    assert (run / "inventory.json").exists() and (run / "findings.json").exists()


def test_a_run_with_a_failed_stage_is_partial_not_done(tmp_path):
    """Audit item 1: nmap exits 2 in discover, the rest of the scan is skipped, and the run used to
    finish `done` — a green Done on the console for a run that scanned nothing."""
    run = setup(tmp_path)
    registry = {"discover": lambda ctx: StageResult("failed", reason="nmap exited 2"),
                "ports": ok(), "wazuh": ok()}
    state = run_pipeline(new_state(["discover", "ports", "wazuh"]), make_ctx(run), {}, registry)
    assert state.stages["ports"].state == "skipped"
    assert state.state == "partial"
    assert json.loads((run / "run.json").read_text())["state"] == "partial"


def test_a_stopped_run_with_a_failed_stage_is_stopped(tmp_path):
    """Stop wins over a failure: an operator who stopped a run after a stage broke stopped it."""
    run = setup(tmp_path)
    guard = FakeGuard(run)

    def failed_and_stopped(ctx):
        guard.stopped = True
        return StageResult("failed", reason="nmap exited 2")

    state = run_pipeline(new_state(["discover", "ports", "wazuh"]), make_ctx(run, guard), {},
                         {"discover": failed_and_stopped, "ports": ok(), "wazuh": ok()})
    assert state.stages["discover"].state == "failed"
    assert state.stages["ports"].state == "stopped"
    assert state.state == "stopped"


def test_a_failed_post_stage_leaves_the_run_done(tmp_path, monkeypatch):
    """pipeline's own rule: a model that is down is a failed stage, never a failed scan, so the two
    advisory post stages cannot turn a whole scan into a partial one."""
    from types import SimpleNamespace

    from scanengine import analyst, report
    from scanengine.analyst_validate import AnalystError

    def down(run_dir, site, now):
        raise AnalystError("the model is down")

    monkeypatch.setattr(analyst, "run_analyst", down)
    monkeypatch.setattr(report, "generate",
                        lambda run_dir, site, now, chrome=None: (run_dir / "report.html",
                                                                 run_dir / "report.pdf"))
    run = setup(tmp_path)
    state = new_state(["discover"])
    state.stages |= {"analyst": StageState(), "report": StageState()}
    ctx = make_ctx(run)
    ctx.site = SimpleNamespace(analyst=object())          # the site has an analyst configured
    finished = run_pipeline(state, ctx, {}, {"discover": ok()})
    assert finished.stages["analyst"].state == "failed"
    assert finished.stages["report"].state == "done"
    assert finished.state == "done"


def test_failed_dependency_skips_dependents(tmp_path):
    run = setup(tmp_path)
    registry = {"discover": lambda ctx: StageResult("failed", reason="boom"),
                "ports": ok(), "versions": ok(), "wazuh": ok()}
    state = run_pipeline(new_state(["discover", "ports", "versions", "wazuh"]), make_ctx(run), {}, registry)
    assert state.stages["ports"].state == "skipped" and state.stages["ports"].reason == "needs discover"
    assert state.stages["versions"].state == "skipped"
    assert state.stages["wazuh"].state == "done"        # independent


def test_exceptions_become_failed_with_reason(tmp_path):
    run = setup(tmp_path)

    def refused(ctx):
        raise Refused("target '198.51.100.5' is not an in-scope literal IPv4")

    def crash(ctx):
        raise RuntimeError("bad xml")

    state = run_pipeline(new_state(["discover", "wazuh"]), make_ctx(run), {},
                         {"discover": refused, "wazuh": crash})
    assert state.stages["discover"].reason.startswith("guard refused:")
    assert state.stages["wazuh"].reason == "RuntimeError: bad xml"


SITE_RULES = ("roles: []\n"
              "rules:\n"
              "  - {id: site-ssh, severity: low, title: SSH is open on a site host,"
              " when: {ports_any: [22]}, action: review}\n")


def test_a_site_rule_reaches_findings(tmp_path):
    """ctx.site_rules is the layer between config/rules.yml and the findings the site reads."""
    run = setup(tmp_path)
    (run / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.10", "mac": "", "seen_by": "arp"}]))
    (run / "ports.xml").write_text(nmap_xml(xhost("192.0.2.10", ports=xport(22, "ssh"))))
    ports.derive(run)
    site_rules = tmp_path / "site-rules.yml"
    site_rules.write_text(SITE_RULES)
    state = run_pipeline(new_state(["discover"]), make_ctx(run, site_rules=site_rules), {},
                         {"discover": ok()})
    assert state.stages["analyse"].state == "done"
    written = json.loads((run / "findings.json").read_text())
    assert written["rule_errors"] == []
    hit = next(f for f in written["findings"] if f["rule"] == "site-ssh")   # a new id, not a default
    assert hit["devices"] == [{"id": "192.0.2.10", "name": ""}]


def test_stop_marks_current_and_remaining_stages(tmp_path):
    run = setup(tmp_path)
    guard = FakeGuard(run)

    def stopping(ctx):
        guard.stopped = True
        raise Stopped("run was stopped")

    state = run_pipeline(new_state(["discover", "ports", "wazuh"]), make_ctx(run, guard), {},
                         {"discover": stopping, "ports": ok(), "wazuh": ok()})
    assert [state.stages[s].state for s in ("discover", "ports", "wazuh")] == ["stopped"] * 3
    assert state.state == "stopped"


def test_a_missing_vendor_table_is_a_warning_in_findings_not_silence(tmp_path):
    """No IEEE table: every vendor is unknown and vendor-based roles (cameras) cannot be given.
    13 Nov this silently dropped a camera; the report has to say why vendors read unknown."""
    run = setup(tmp_path)
    run_pipeline(new_state(["discover"]), make_ctx(run), {}, {"discover": ok()})
    warnings = json.loads((run / "findings.json").read_text())["warnings"]
    assert any("vendor table" in w for w in warnings)


def test_a_loaded_vendor_table_leaves_no_warning(tmp_path):
    run = setup(tmp_path)
    run_pipeline(new_state(["discover"]), make_ctx(run), {"0050C2": "Example"}, {"discover": ok()})
    assert json.loads((run / "findings.json").read_text())["warnings"] == []


def test_smb_runs_after_versions_and_needs_ports():
    from scanengine.pipeline import DEPENDS, STAGE_ORDER, default_registry
    assert STAGE_ORDER.index("smb") == STAGE_ORDER.index("versions") + 1
    assert DEPENDS["smb"] == "ports" and "smb" in default_registry()


def test_web_needs_ports_only_so_quick_can_run_httpx():
    from scanengine.pipeline import DEPENDS
    assert DEPENDS["web"] == "ports"


def test_tls_runs_after_web_and_needs_ports():
    from scanengine.pipeline import DEPENDS, STAGE_ORDER, default_registry
    # NEXT 409: login sits between (it reads web's answers), so tls is two after web, not one
    assert STAGE_ORDER.index("tls") == STAGE_ORDER.index("login") + 1 == STAGE_ORDER.index("web") + 2
    assert DEPENDS["tls"] == "ports" and "tls" in default_registry()


def test_ssh_runs_after_tls_and_needs_ports():
    from scanengine.pipeline import DEPENDS, STAGE_ORDER, default_registry
    assert STAGE_ORDER.index("ssh") == STAGE_ORDER.index("tls") + 1
    assert DEPENDS["ssh"] == "ports" and "ssh" in default_registry()


def test_winreg_runs_after_smb_and_needs_it():
    from scanengine.pipeline import DEPENDS, STAGE_ORDER, default_registry
    assert STAGE_ORDER.index("winreg") == STAGE_ORDER.index("smb") + 1
    assert DEPENDS["winreg"] == "smb" and "winreg" in default_registry()


def test_winreg_skips_itself_when_the_site_has_no_cred_block(tmp_path):
    """M6b-win Task 8: a standard run on a site that never asked for this has the stage skipped
    with the site's reason, and every stage before it unchanged."""
    from scanengine.stages import winreg
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover", "ports", "smb", "winreg"]), make_ctx(run), {},
                         {"discover": ok(), "ports": ok(), "smb": ok(), "winreg": winreg.run})
    assert state.stages["smb"].state == "done"
    assert state.stages["winreg"].state == "skipped"
    assert state.stages["winreg"].reason == "site has no cred: block"
    assert state.state == "done"
    saved = json.loads((run / "run.json").read_text())
    assert saved["stages"]["winreg"]["state"] == "skipped"


# --- M5 Task 8: the eight stages in the profiles ----------------------------------------------
def test_profiles_select_the_m5_stages():
    import yaml
    from scanengine.pipeline import STAGE_ORDER
    assert STAGE_ORDER == ("discover", "ports", "versions", "smb", "winreg", "web", "login",
                           "tls", "ssh", "fragile", "wazuh")
    profiles = yaml.safe_load((CONFIG / "profiles.yml").read_text())
    assert profiles["quick"] == {"stages": ["discover", "ports", "web", "wazuh"],
                                 "top_ports": 100, "nuclei": False}      # web = httpx only
    # standard also names the AI services' default ports (AI1); quick and full get none
    assert profiles["standard"] == {"stages": list(STAGE_ORDER), "top_ports": 1000, "nuclei": True,
                                    "extra_ports": [11434, 7860, 8188, 6274, 6333], "common_ports": True}
    assert profiles["full"] == {"stages": list(STAGE_ORDER), "top_ports": "full", "nuclei": True}



def test_pipeline_writes_counts_while_a_stage_is_running(tmp_path, monkeypatch):
    """A stage can publish counts mid-run: run.json shows them while state is still running.

    NEXT 514 (nit 3): the stage's counts also carry the scanner load; pin the load reader to a
    fixed snapshot so the assertion never reads the real machine (a platform without
    getloadavg/cpu_count) and checks exactly what was recorded."""
    monkeypatch.setattr("scanengine.loadavg.snapshot",
                        lambda: {"load_1m": 1.5, "load_5m": 0.75, "load_15m": 0.5, "load_cores": 8})
    run = setup(tmp_path)
    seen = {}

    def ok(ctx):
        return StageResult("done")

    def web_stage(ctx):
        ctx.report_counts({"total_requests": 106880, "eta_s": 2137.6})
        data = json.loads((run / "run.json").read_text())
        assert data["stages"]["web"]["state"] == "running"
        seen.update(data["stages"]["web"]["counts"])
        return StageResult("done", counts={"total_requests": 106880, "eta_s": 2137.6, "findings": 0})

    state = run_pipeline(new_state(["discover", "ports", "web"]), make_ctx(run), {},
                         registry={"discover": ok, "ports": ok, "web": web_stage})
    # NEXT 514: the pipeline also records the scanner's own load at stage start; it is a count
    # like any other, so compare the mid-stage counts this test is about, not the whole map
    assert {k: v for k, v in seen.items() if not k.startswith("load_")} == {
        "total_requests": 106880, "eta_s": 2137.6}
    assert {k: v for k, v in seen.items() if k.startswith("load_")} == {
        "load_1m": 1.5, "load_5m": 0.75, "load_15m": 0.5, "load_cores": 8}
    assert state.stages["web"].state == "done"
    assert state.stages["web"].counts["total_requests"] == 106880


def test_run_records_resolved_intensity(tmp_path):
    """run.json says how fast the run really was: every Intensity field, preset included, as the
    guard's last cap leaves it (an over-ceiling value is recorded clamped, an open key filled)."""
    import dataclasses
    from scanengine.intensity import Intensity, clamp_to_ceiling
    run = setup(tmp_path)
    asked = Intensity(preset="scale", preset_explicit=True, web_rps=99999)
    ctx = make_ctx(run, intensity=asked)
    state = run_pipeline(new_state(["discover"]), ctx, {}, {"discover": ok()})
    expected = dataclasses.asdict(clamp_to_ceiling(asked)[0])
    assert set(state.intensity) == {f.name for f in dataclasses.fields(Intensity)}
    assert "preset" in state.intensity
    assert state.intensity == expected and state.intensity["web_rps"] == 1600
    assert json.loads((run / "run.json").read_text())["intensity"] == expected
    assert RunState.load(run).intensity == expected


def test_a_partial_upstream_stage_still_lets_its_dependants_run(tmp_path):
    """PORTS-FAIL-1 (R27): ports `partial` (failed confirmation groups, naabu's ports kept) must not
    skip versions/web/tls; a `failed` upstream still does."""
    run = setup(tmp_path)
    ran = []
    registry = {"discover": ok(), "ports": lambda ctx: StageResult("partial", reason="group 1"),
                "versions": lambda ctx: ran.append("versions") or StageResult("done")}
    state = run_pipeline(new_state(["discover", "ports", "versions"]), make_ctx(run), {}, registry)
    assert ran == ["versions"] and state.stages["versions"].state == "done"
    assert state.stages["ports"].state == "partial"


def _report_stage_run(tmp_path, monkeypatch, generate):
    from scanengine import report
    monkeypatch.setattr(report, "generate", generate)
    run = setup(tmp_path)
    state = new_state(["discover"])
    state.stages |= {"report": StageState()}
    return run, run_pipeline(state, make_ctx(run), {}, {"discover": ok()}), report


def test_the_report_stage_fails_cleanly_while_another_print_holds_the_run(tmp_path, monkeypatch):
    """NEXT 108: `scan report RUN` (or a console) printing this run beside the engine's own report stage must not
    double-print: the stage takes the run's print lock and, refused, is a failed stage with the lock's words."""
    from scanengine import report
    from scanengine.sitelock import PRINT_BUSY, acquire_print
    calls = []
    monkeypatch.setattr(report, "generate", lambda *a, **k: calls.append(1))
    run = setup(tmp_path)
    state = new_state(["discover"])
    state.stages |= {"report": StageState()}
    holder = acquire_print(run)                               # another print of this run is under way
    try:
        finished = run_pipeline(state, make_ctx(run), {}, {"discover": ok()})
    finally:
        holder.release()
    assert finished.stages["report"].state == "failed" and finished.stages["report"].reason.startswith(PRINT_BUSY)
    assert calls == [] and finished.state == "done"          # a failed advisory stage never fails the scan


def test_the_report_stage_gives_the_print_lock_back_on_every_end(tmp_path, monkeypatch):
    from scanengine.sitelock import acquire_print
    run, finished, _ = _report_stage_run(tmp_path, monkeypatch, lambda run_dir, site, now, chrome=None: (None, None))
    assert finished.stages["report"].state == "done"
    acquire_print(run).release()                              # not left held after a good print

    def boom(*a, **k):
        raise RuntimeError("chrome fell over")
    (tmp_path / "again").mkdir()
    run2, finished2, _ = _report_stage_run(tmp_path / "again", monkeypatch, boom)
    assert finished2.stages["report"].state == "failed" and "chrome fell over" in finished2.stages["report"].reason
    acquire_print(run2).release()                             # nor after a bad one


def test_the_report_stage_is_refused_by_a_print_in_another_process(tmp_path, monkeypatch):
    from scanengine import report
    from scanengine.sitelock import PRINT_BUSY
    from test_print_flock import hold_in_another_process, let_go
    monkeypatch.setattr(report, "generate", lambda *a, **k: (_ for _ in ()).throw(AssertionError("printed twice")))
    run = setup(tmp_path)
    state = new_state(["discover"])
    state.stages |= {"report": StageState()}
    p = hold_in_another_process(run)
    try:
        finished = run_pipeline(state, make_ctx(run), {}, {"discover": ok()})
    finally:
        let_go(p)
    assert finished.stages["report"].state == "failed" and finished.stages["report"].reason.startswith(PRINT_BUSY)
