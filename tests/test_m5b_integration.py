"""M5b deferred integration: the vulns step, update-kb in the cli, the CVE report section and the
vuln_* rule conditions. Synthetic data only: documentation addresses, invented products and CVE
ids, a store built in tmp_path. No network, no real knowledge base.
"""
import json
from pathlib import Path

from helpers import make_scope
from scanengine import inventory

SCOPE = make_scope(["192.0.2.0/24"])


def vport(n, service, product, version, cpes, proto="tcp"):
    """A port record as parsers._port writes it into versions.json."""
    return {"port": n, "proto": proto, "service": service,
            "product": " ".join(filter(None, (product, version))), "version": version,
            "cpes": list(cpes), "scripts": {}, "cert_sha1": None}


def plant_versions(run_dir: Path, hosts: dict, ports_only: dict | None = None) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    ips = sorted(set(hosts) | set(ports_only or {}))
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                                    for ip in ips]))
    (run_dir / "versions.json").write_text(json.dumps(
        {ip: {"ports": ports, "hostscripts": {}} for ip, ports in hosts.items()}))
    (run_dir / "ports.json").write_text(json.dumps(
        {ip: [{"port": p, "proto": "tcp", "service": "", "product": "", "scripts": {},
               "cert_sha1": None} for p in ps]
         for ip, ps in (ports_only or {}).items()}))
    return run_dir


# --- 1. inventory: port records carry cpes and version (Task 13's remainder) ----------------------

def test_inventory_port_records_carry_the_cpes_and_the_version(tmp_path):
    run = plant_versions(tmp_path / "run", {"192.0.2.10": [
        vport(22, "ssh", "WidgetSSH", "9.9p9 Ubuntu 1ubuntu0.5",
              ["cpe:/a:acme:widgetssh:9.9p9", "cpe:/o:canonical:ubuntu_linux"])]},
        ports_only={"192.0.2.10": [8080]})
    dev, = inventory.build(run, {}, SCOPE)
    by_port = {p["port"]: p for p in dev["ports"]}
    assert by_port[22] == {"port": 22, "proto": "tcp", "service": "ssh",
                           "product": "WidgetSSH 9.9p9 Ubuntu 1ubuntu0.5",
                           "version": "9.9p9 Ubuntu 1ubuntu0.5",
                           "cpes": ["cpe:/a:acme:widgetssh:9.9p9", "cpe:/o:canonical:ubuntu_linux"]}
    # a port only the port listing saw: no version, no cpes (a list, never "")
    assert by_port[8080]["version"] == "" and by_port[8080]["cpes"] == []


def test_a_versions_json_without_the_new_keys_still_builds(tmp_path):
    """versions.json from before Task 13 has neither key: the port reads as no version, no cpes."""
    old = {"port": 80, "proto": "tcp", "service": "http", "product": "Acme httpd 1.0",
           "scripts": {}, "cert_sha1": None}
    dev, = inventory.build(plant_versions(tmp_path / "run", {"192.0.2.11": [old]}), {}, SCOPE)
    assert dev["ports"][0]["version"] == "" and dev["ports"][0]["cpes"] == []


# --- 2. the vulns step: after the scan stages, before analyse, local only -------------------------

import pytest  # noqa: E402

import scanengine.vulnkb.http as vulnkb_http  # noqa: E402
from vuln_fixture import EXPECTED, build_store, empty_store, plant_run  # noqa: E402


@pytest.fixture
def no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("the vulns step must not touch the network")
    monkeypatch.setattr("socket.socket", blocked)
    monkeypatch.setattr(vulnkb_http, "https_get", blocked)


def rows(run_dir):
    return [(r["device"], r["port"], r["cve"], r["confidence"], r["status"])
            for r in json.loads((run_dir / "vulns.json").read_text())]


def test_the_services_come_from_the_inventory_ports_with_something_to_match(tmp_path):
    from scanengine.vulns import observed_services
    devices = inventory.build(plant_run(tmp_path / "run"), {}, SCOPE)
    svcs = observed_services(devices)
    assert [(s.device, s.port) for s in svcs] == [("192.0.2.10", 80), ("192.0.2.21", 22),
                                                 ("192.0.2.30", 80)]      # 9100: no product, no cpe
    ssh = svcs[1]
    assert ssh.banner == "OpenSSH 9.9p9 Ubuntu 1ubuntu0.5" and ssh.service == "ssh"
    assert ssh.cpes == ("cpe:/a:openbsd:openssh:9.9p9", "cpe:/o:canonical:ubuntu_linux")
    assert ssh.version == "9.9p9 Ubuntu 1ubuntu0.5" and ssh.cpe is None and ssh.package is None


def test_the_vulns_step_writes_vulns_json_from_the_kb(tmp_path, no_network):
    from scanengine.vulns import run_vulns
    run = plant_run(tmp_path / "run")
    kb = build_store(tmp_path / "kb.sqlite")
    res = run_vulns(run, inventory.build(run, {}, SCOPE), kb)
    assert res.state == "done" and res.reason is None
    assert rows(run) == EXPECTED
    assert res.counts == {"services": 3, "cves": 6, "kev": 1, "distro": 3, "banner": 3}


def test_a_missing_kb_skips_the_step_with_a_note_and_creates_nothing(tmp_path, no_network):
    from scanengine.vulns import run_vulns
    run = plant_run(tmp_path / "run")
    kb = tmp_path / "nowhere" / "kb.sqlite"
    res = run_vulns(run, inventory.build(run, {}, SCOPE), kb)
    assert res.state == "skipped" and "no vulnerability knowledge base" in res.reason
    assert "scan update-kb" in res.reason and "scan import-kb" in res.reason
    assert not (run / "vulns.json").exists() and not kb.parent.exists()


def test_an_empty_kb_skips_the_step_with_a_note(tmp_path, no_network):
    from scanengine.vulns import run_vulns
    run = plant_run(tmp_path / "run")
    res = run_vulns(run, inventory.build(run, {}, SCOPE), empty_store(tmp_path / "kb.sqlite"))
    assert res.state == "skipped" and "holds no CVEs" in res.reason
    assert not (run / "vulns.json").exists()


def test_a_file_that_is_not_a_kb_fails_the_step_without_raising(tmp_path, no_network):
    import sqlite3
    from scanengine.vulns import run_vulns
    run = plant_run(tmp_path / "run")
    junk = tmp_path / "junk.sqlite"
    junk.write_text("not a database at all")
    other = tmp_path / "other.sqlite"
    sqlite3.connect(other).execute("CREATE TABLE t (x)").connection.close()
    for path in (junk, other):
        res = run_vulns(run, inventory.build(run, {}, SCOPE), path)
        assert res.state == "failed" and str(path) in res.reason
    assert not (run / "vulns.json").exists()


def test_the_vulns_step_never_writes_to_the_kb(tmp_path, no_network):
    from scanengine.vulns import run_vulns
    import hashlib
    run = plant_run(tmp_path / "run")
    kb = build_store(tmp_path / "kb.sqlite")
    before = hashlib.sha256(kb.read_bytes()).hexdigest()
    run_vulns(run, inventory.build(run, {}, SCOPE), kb)
    assert hashlib.sha256(kb.read_bytes()).hexdigest() == before


def _pipeline(tmp_path, kb, stages=("vulns", "analyse")):
    import shutil
    from helpers import make_ctx
    from scanengine.pipeline import run_pipeline
    from scanengine.run import RunState, StageState
    run = plant_run(tmp_path / "20261113_100000")
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", run / "rules.yml")
    ctx = make_ctx(run, scope=SCOPE)
    ctx.vulnkb = kb
    assert ctx.siem is None                                   # works with siem: none
    state = RunState(id=run.name, range="192.0.2.0/24", profile="standard",
                     started="2026-11-13T10:00:00+05:30", scanner_ip="192.0.2.2", privileged=False,
                     stages={"discover": StageState()} | {s: StageState() for s in stages})
    ok = lambda c: __import__("scanengine.stages", fromlist=["StageResult"]).StageResult("done")  # noqa: E731
    return run, run_pipeline(state, ctx, {}, {"discover": ok})


def test_the_pipeline_runs_vulns_before_analyse_and_analyse_sees_them(tmp_path, no_network):
    run, state = _pipeline(tmp_path, build_store(tmp_path / "kb.sqlite"))
    v = state.stages["vulns"]
    assert v.state == "done" and v.counts["cves"] == 6
    assert state.stages["analyse"].state == "done"
    assert list(state.stages) == ["discover", "vulns", "analyse"]
    assert v.finished <= state.stages["analyse"].started
    devices = {d["id"]: d for d in json.loads((run / "inventory.json").read_text())}
    assert [x["cve"] for x in devices["192.0.2.21"]["vulns"]] == [
        "CVE-0000-0201", "CVE-0000-0202", "CVE-0000-0203"]
    assert devices["192.0.2.40"]["vulns"] == []


def test_the_pipeline_records_a_skipped_vulns_step_and_still_analyses(tmp_path, no_network):
    run, state = _pipeline(tmp_path, tmp_path / "absent.sqlite")
    v = state.stages["vulns"]
    assert v.state == "skipped" and "no vulnerability knowledge base" in v.reason
    assert state.stages["analyse"].state == "done"
    saved = json.loads((run / "run.json").read_text())
    assert saved["stages"]["vulns"]["reason"] == v.reason       # what the run page shows
    devices = json.loads((run / "inventory.json").read_text())
    assert all("vulns" not in d for d in devices)                # not looked up: no claim


def test_the_run_page_shows_the_skipped_vulns_note(tmp_path, no_network):
    from app.web_runs import _stage_rows
    run, state = _pipeline(tmp_path, tmp_path / "absent.sqlite")
    rows_ = _stage_rows(json.loads((run / "run.json").read_text()))
    v = next(r for r in rows_ if r["name"] == "vulns")
    assert v["state"] == "skipped" and "scan update-kb" in v["reason"]


def test_rebuild_reruns_the_vulns_step_and_records_it(tmp_path, monkeypatch, no_network):
    import argparse
    from scanengine import cli
    from scanengine.run import RunState
    from test_report_context import make_site
    sites = tmp_path / "sites"
    make_site(sites, name="lab")
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setenv("SCAN_VULNKB", str(build_store(tmp_path / "kb.sqlite")))
    monkeypatch.setattr(cli, "_oui_table", lambda path=None: {})
    run = plant_run(tmp_path / "runs" / "lab" / "20261113_100000")
    RunState(id=run.name, range="192.0.2.0/24", profile="standard",
             started="2026-11-13T10:00:00+05:30", scanner_ip=None, privileged=False, stages={},
             state="done", site="lab").save(run)
    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run), site=None)) == 0
    assert rows(run) == EXPECTED
    assert RunState.load(run).stages["vulns"].state == "done"


# --- 3. scan update-kb / export-kb / import-kb: thin wrappers, the same download gate ------------

@pytest.fixture
def fake_update(monkeypatch):
    """update_kb replaced by a recorder: no test downloads anything."""
    import scanengine.vulnkb.__main__ as vmain
    from scanengine.vulnkb.update import UpdateKbResult
    calls = []

    def fake(**kw):
        calls.append(kw)
        store = Path(kw["store_path"])
        return UpdateKbResult(ok=True, feeds=[], peak_rss_bytes=1, attribution_path=store.with_name(
            "ATTRIBUTION.txt"), store_path=store, notes=["synthetic"], downloads=[])
    monkeypatch.setattr(vmain, "update_kb", fake)
    return calls


def test_update_kb_without_the_download_flags_makes_no_call(tmp_path, fake_update, no_network,
                                                            capsys):
    from scanengine import cli
    assert cli.main(["update-kb", "--store", str(tmp_path / "kb.sqlite")]) == 2
    assert cli.main(["update-kb", "--download", "--store", str(tmp_path / "kb.sqlite")]) == 2
    assert fake_update == []
    err = capsys.readouterr().err
    assert "no network call made" in err and "--i-understand-this-downloads-publisher-feeds" in err


def test_update_kb_with_both_flags_calls_the_updater_with_the_options(tmp_path, fake_update,
                                                                     no_network, capsys):
    from scanengine import cli
    store = tmp_path / "kb.sqlite"
    assert cli.main(["update-kb", "--download", "--i-understand-this-downloads-publisher-feeds",
                     "--feeds", "kev,epss", "--releases", "jammy", "--store", str(store)]) == 0
    call, = fake_update
    assert call["allow_network"] is True and call["feeds"] == ["kev", "epss"]
    assert call["ubuntu_releases"] == ("jammy",) and Path(call["store_path"]) == store
    assert "Sources and licences:" in capsys.readouterr().out


def test_update_kb_defaults_to_the_kb_the_vulns_step_reads(tmp_path, fake_update, no_network,
                                                          monkeypatch):
    from scanengine import cli
    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path / "elsewhere.sqlite"))
    assert cli.main(["update-kb", "--download", "--i-understand-this-downloads-publisher-feeds",
                     "--feeds", "kev"]) == 0
    assert Path(fake_update[0]["store_path"]) == tmp_path / "elsewhere.sqlite"


def test_export_kb_then_import_kb_round_trips_a_synthetic_store(tmp_path, no_network, capsys):
    from scanengine import cli
    src = build_store(tmp_path / "a" / "kb.sqlite")
    bundle = tmp_path / "bundle"
    assert cli.main(["export-kb", "--dest", str(bundle), "--store", str(src)]) == 0
    dest = tmp_path / "b" / "kb.sqlite"
    assert cli.main(["import-kb", "--from", str(bundle), "--store", str(dest)]) == 0
    from scanengine.vulnkb.store import VulnStore
    s = VulnStore.open_readonly(dest)
    assert s.has_cves()
    s.close()


def test_import_kb_of_a_bad_bundle_is_one_message_not_a_traceback(tmp_path, no_network, capsys):
    from scanengine import cli
    assert cli.main(["import-kb", "--from", str(tmp_path / "nothing"),
                     "--store", str(tmp_path / "kb.sqlite")]) == 1
    err = capsys.readouterr().err
    assert err.startswith("vulnkb:") and "Traceback" not in err
