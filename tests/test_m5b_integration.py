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
            for r in json.loads((run_dir / "vulns.json").read_text())["vulns"]]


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
    # 9100 has neither product string nor CPE: matched nothing, and counted as what it was
    # NEXT 70 (a): the headline's own count (vuln_totals): 3 distro rows confirmed = 3 matches;
    # VULN-ACCURACY-29N: the 2 banner rows (0101 the KEV one) are possible, version banner only,
    # apart with 0301 (distro-patched, unverified); 0204 is ruled out
    assert res.counts == {"services": 3, "services_without_product": 1, "versions_not_exact": 0, "matches": 3,
                          "kev": 0, "likely": 0, "possible": 3,
                          "ruled_out": 1}       # 0204: fixed at exactly this package version
    assert list(res.counts) == ["services", "services_without_product", "versions_not_exact", "matches", "kev",
                                "likely", "possible", "ruled_out"]   # report §7 shows this order
    # one count: the stage row and the report's own totals, read back from vulns.json, agree
    from scanengine import vulns as vulns_mod
    from scanengine.report_vulns import vulns_context
    totals = vulns_context(vulns_mod.load_vulns(run), inventory.build(run, {}, SCOPE), None, None,
                           vulns_mod.load_ruled_out(run))["totals"]
    assert {k: res.counts[k] for k in vulns_mod.STAGE_TOTALS} == {k: totals[k] for k in vulns_mod.STAGE_TOTALS}
    # as the console's stage table speaks it
    from app.views import counts_text
    assert counts_text(res.counts) == ("services 3 · services without product 1 · versions not exact 0 · matches 3 · kev 0 · "
                                       "likely 0 · possible 3 · ruled out 1")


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


def test_the_vulns_step_print_omits_counts_no_reader_prints(tmp_path, monkeypatch, capsys):
    """rebuild/import print uses the same COUNTS_NOT_SHOWN filter as stage_line: a hidden key
    in the counts never reaches the screen, a normal key still does."""
    from scanengine import cli
    from scanengine.run import RunState
    from scanengine.stages import StageResult
    run = plant_run(tmp_path / "run")
    RunState(id="run", range="192.0.2.0/24", profile="standard",
             started="2026-11-13T10:00:00+05:30", scanner_ip=None, privileged=False,
             stages={}, state="done").save(run)
    monkeypatch.setattr(cli.vulns, "run_vulns",
                        lambda *_a, **_k: StageResult("done",
                                                      counts={"matches": 5, "estimate_basis": "exact"}))
    monkeypatch.setattr(cli.inventory, "build", lambda *_a, **_k: [])
    monkeypatch.setattr(cli.cdn, "load", lambda *_a, **_k: {})
    cli._vulns_step(run, SCOPE, {})
    out = capsys.readouterr().out
    assert "matches" in out and "5" in out
    assert "estimate_basis" not in out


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
    assert v.state == "done" and v.counts["matches"] == 3 and v.counts["possible"] == 3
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


# --- 4. rule conditions vuln_kev / vuln_epss_min / vuln_confidence_in -----------------------------

from scanengine import rules as rules_mod  # noqa: E402


def vdev(*vulns, ip="192.0.2.50", looked_up=True):
    d = {"id": ip, "ips": [ip], "names": {"netbios": None, "rdp": None, "tls": []}, "ports": [],
         "vendor": "", "smb_signing": None, "role": "server"}
    if looked_up:
        d["vulns"] = [dict({"port": 22, "cve": "CVE-0000-9999", "cvss": 9.0, "kev": False,
                            "epss": None, "confidence": "distro", "status": "vulnerable",
                            "source": "oval"}, **v) for v in vulns]
    return d


def test_the_vuln_conditions_are_checked_when_a_rule_is_loaded():
    check = rules_mod._check_when
    assert check({"vuln_kev": True}) is None and check({"vuln_epss_min": 0.5}) is None
    assert check({"vuln_confidence_in": ["distro", "authenticated"]}) is None
    assert "vuln_kev must be true or false" in check({"vuln_kev": "yes"})
    for bad in (-0.1, 1.5, "0.5", True):
        assert "vuln_epss_min must be a number from 0 to 1" in check({"vuln_epss_min": bad})
    for bad in ([], ["confirmed"], "distro"):
        assert "vuln_confidence_in" in check({"vuln_confidence_in": bad})


def test_the_vuln_conditions_must_hold_on_one_and_the_same_cve_row():
    d = vdev({"kev": True, "confidence": "banner"}, {"kev": False, "confidence": "distro"})
    assert rules_mod.matches(d, {"vuln_kev": True})
    assert rules_mod.matches(d, {"vuln_confidence_in": ["distro"]})
    assert not rules_mod.matches(d, {"vuln_kev": True, "vuln_confidence_in": ["distro"]})
    e = vdev({"epss": 0.7}, {"epss": 0.1, "kev": True})
    assert rules_mod.matches(e, {"vuln_epss_min": 0.5})
    assert not rules_mod.matches(e, {"vuln_epss_min": 0.5, "vuln_kev": True})
    assert not rules_mod.matches(vdev({"epss": None}), {"vuln_epss_min": 0.0})   # no score: no claim


def test_a_device_never_looked_up_matches_no_vuln_condition():
    assert not rules_mod.matches(vdev(looked_up=False), {"vuln_kev": False})
    assert not rules_mod.matches(vdev(), {"vuln_kev": True})                       # looked up, none


def _rule(severity, when):
    return rules_mod.Rule("r", severity, "t", when, "a")


def test_a_banner_alone_never_makes_a_critical():
    banner_kev = vdev({"kev": True, "confidence": "banner"})
    unverified_kev = vdev({"kev": True, "confidence": "banner",
                           "status": "distro-patched, unverified"})
    distro_kev = vdev({"kev": True, "confidence": "distro"})
    for d in (banner_kev, unverified_kev):
        assert rules_mod.evaluate([d], [_rule("critical", {"vuln_kev": True})]) == []
    # VULN-ACCURACY-29N: nor a high; a medium rule may still name a banner KEV row ("check first")
    assert rules_mod.evaluate([banner_kev], [_rule("high", {"vuln_kev": True})]) == []
    assert rules_mod.evaluate([banner_kev], [_rule("medium", {"vuln_kev": True})]) != []
    assert rules_mod.evaluate([distro_kev], [_rule("critical", {"vuln_kev": True})]) != []


def test_a_critical_rule_that_names_banner_confidence_is_a_rule_error(tmp_path):
    f = tmp_path / "rules.yml"
    f.write_text("rules:\n  - id: kev-any\n    severity: critical\n    title: t\n    action: a\n"
                 "    when: { vuln_kev: true, vuln_confidence_in: [banner, distro] }\n")
    rs = rules_mod.load(f)
    assert rs.rules == [] and "banner alone never makes a critical" in rs.errors[0]


def test_the_product_rules_flag_known_exploited_cves_by_confidence(tmp_path, no_network):
    from scanengine.analyse import analyse
    from scanengine.vulns import run_vulns
    CONFIG = Path(__file__).resolve().parents[1] / "config"
    run = plant_run(tmp_path / "run")
    run_vulns(run, inventory.build(run, {}, SCOPE), build_store(tmp_path / "kb.sqlite"))
    analyse(run, CONFIG, SCOPE, {}, "192.0.2.0/24", "standard")
    found = {f["rule"]: f for f in json.loads((run / "findings.json").read_text())["findings"]}
    banner = found["vuln-kev-banner"]
    assert banner["severity"] == "medium" and [d["id"] for d in banner["devices"]] == ["192.0.2.10"]
    assert "version banner only: check first" in banner["title"]
    assert "vuln-kev-confirmed" not in found          # the only KEV row here is a banner one


# --- 5. the report's CVE section and the site's no-fix noise option -------------------------------

from datetime import datetime  # noqa: E402

NOW = datetime.fromisoformat("2026-11-13T12:00:00+05:30")


def _site(tmp_path, vulns_block="absent"):
    import yaml
    from scanengine.site import load_site
    from test_report_context import make_site
    d = make_site(tmp_path / "sites", name="lab")
    if vulns_block != "absent":
        cfg = yaml.safe_load((d / "site.yml").read_text())
        cfg["vulns"] = vulns_block
        (d / "site.yml").write_text(yaml.safe_dump(cfg))
    return load_site("lab", root=tmp_path / "sites")


def _report_run(tmp_path, kb="build"):
    """A run the pipeline made: vulns step (or its skip), analyse, run.json with both stages."""
    from scanengine.analyse import analyse
    from scanengine.run import RunState, StageState
    from scanengine.vulns import run_vulns
    run = plant_run(tmp_path / "runs" / "lab" / "20261113_100000")
    store = build_store(tmp_path / "kb.sqlite") if kb == "build" else tmp_path / "absent.sqlite"
    res = run_vulns(run, inventory.build(run, {}, SCOPE), store)
    RunState(id=run.name, range="192.0.2.0/24", profile="standard",
             started="2026-11-13T10:00:00+05:30", scanner_ip="192.0.2.2", privileged=False,
             stages={"vulns": StageState(res.state, res.reason, counts=res.counts),
                     "analyse": StageState("done")}, state="done",
             finished="2026-11-13T10:30:00+05:30", site="lab").save(run)
    analyse(run, Path(__file__).resolve().parents[1] / "config", SCOPE, {}, "192.0.2.0/24",
            "standard")
    return run


def _ctx(tmp_path, **kw):
    from scanengine import report
    site = _site(tmp_path, kw.pop("vulns_block", "absent"))
    return report.build_context(_report_run(tmp_path, **kw), site, NOW)


def _main_cves(page):
    """Page 4 of the v2 main report (known vulnerabilities): its own <section>, opening tag to close."""
    i = page.index('id="cves">')
    return page[i:page.index("</section>", i)]


def _annex_sec(page, letter):
    """One annex section: `annex-<letter>` ("cve", "g", "h"...), opening tag to close."""
    i = page.index(f'<section id="annex-{letter.lower()}"')
    return page[i:page.index("</section>", i)]


def _cve_tables(page):
    """The main report's page 4 (the tiers, the cards and the worst-matches table). The annex's "CVEs by
    host" view prints every checked CVE, the ones Appendices G and H keep out of the main tables among
    them, so what is left out of the main page is left out of this and no more."""
    return _main_cves(page)


def test_the_old_vulns_key_loads_with_a_notice(tmp_path):
    from scanengine.site import HIDE_LOW_NOFIX_GONE, SiteError
    assert _site(tmp_path / "a").notices == ()
    for i, value in enumerate([True, False, "no"]):
        assert _site(tmp_path / f"b{i}", {"hide_low_nofix": value}).notices == (HIDE_LOW_NOFIX_GONE,)
    for i, (block, says) in enumerate([({"hide_nofix": True},
                                        "unknown key(s) hide_nofix (vulns has no settings any more)"),
                                       (["x"], "vulns must be a mapping")]):
        with pytest.raises(SiteError) as exc:
            _site(tmp_path / f"c{i}", block)
        assert says in str(exc.value)


def test_the_cve_section_cards_and_tables_from_a_synthetic_run(tmp_path, no_network):
    v = _ctx(tmp_path)["vulns"]
    # VULN-ACCURACY-29N: the two banner rows (0101, 0102) are possible, out of the cards and tables
    assert v["status"] == "done" and v["total"] == 6 and v["shown"] == 3 and "hidden_nofix" not in v
    assert v["unverified"] == 3
    c = v["cards"]
    # 0202, the no-fix row (CVSS 5.0), now counts: 15.6 + 5.0 over 2 + 1 rows
    assert c["worst_device"] == {"id": "192.0.2.21", "name": "192.0.2.21", "cvss_sum": 20.6,
                                 "count": 3}
    # 0202 joins the ssh service: 3 CVEs there against Acme's 2, so ssh is the top product now
    # NEXT 506: the card is a headline (product + version once); the package string stays in the annex
    assert c["top_product"] == {"product": "OpenSSH 9.9p9", "devices": 1, "cves": 3}
    assert c["worst_cve"] == {"cve": "CVE-0000-0203", "cvss": 8.1, "epss": None, "kev": False,
                              "confidence": ["distro, no fix released"], "cvss_text": "CVSS 8.1"}
    dev = v["by_device"]
    assert [r["id"] for r in dev["rows"]] == ["192.0.2.21"]
    assert dev["more"] == 0
    ssh = dev["rows"][0]
    assert ssh["port"] == 22 and ssh["product"] == "OpenSSH 9.9p9 Ubuntu 1ubuntu0.5"
    # 0202 (CVSS 5.0, the no-fix row) now counts: one more medium
    assert ssh["by_severity"] == {"critical": 0, "high": 2, "medium": 1, "low": 0, "unknown": 0}
    assert ssh["max_cvss"] == 8.1 and ssh["kev"] is False
    assert ssh["confidence"] == ["distro", "distro, no fix released"]
    assert [r["product"] for r in v["by_product"]["rows"]] == [
        "OpenSSH 9.9p9 Ubuntu 1ubuntu0.5"]       # the banner-only Acme rows are possible now
    assert [r["cve"] for r in v["by_cve"]["rows"]] == [
        "CVE-0000-0203", "CVE-0000-0201", "CVE-0000-0202"]   # 0202 last: lowest CVSS
    # Appendix G lists every no-fix row: 0203 (CVSS 7+, no fix) as well as 0202
    assert [r["cve"] for r in v["appendix_nofix"]["rows"]] == ["CVE-0000-0202", "CVE-0000-0203"]
    assert "CVE-0000-0202" in [r["cve"] for r in v["by_cve"]["rows"]]


def test_long_tables_are_capped_with_a_count_of_the_rest():
    from scanengine.report_vulns import TABLE_CAP, vulns_context
    rows = [{"device": "192.0.2.10", "port": 80, "cve": f"CVE-0000-{i:04d}", "cvss": 5.0,
             "kev": False, "epss": None, "confidence": "distro", "status": "vulnerable",
             "source": "oval"} for i in range(TABLE_CAP + 7)]
    devices = [{"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {},
                "ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "Acme 1"}]}]
    v = vulns_context(rows, devices, stage=None)
    assert len(v["by_cve"]["rows"]) == TABLE_CAP and v["by_cve"]["more"] == 7
    assert v["total"] == TABLE_CAP + 7


def test_the_page_labels_banner_rows_and_carries_the_notices(tmp_path, no_network):
    from scanengine import report
    from scanengine.vulnkb.nvd import NVD_NOTICE_TOU
    site = _site(tmp_path)
    ctx = report.build_context(_report_run(tmp_path), site, NOW)
    html, annex = report.render_main(ctx), report.render_annex(ctx)
    sec = _main_cves(html)
    assert NVD_NOTICE_TOU in sec and "EPSS data: FIRST.org" in sec
    assert "version banner only" in sec and "distro, no fix released" in sec
    # never shown as confirmed: in the rows' own labels (the worst-matches table, the annex's per-CVE tables); the
    # page's explanatory paragraph legitimately says what "confirmed" means
    rows = sec[sec.index("<table"):sec.index("</table>")] + _annex_sec(annex, "cve")
    assert rows.count("confirmed") == rows.count("not confirmed")
    # NEXT 70 (c): a label holds a comma itself, so a row's labels are joined with "; ", never
    # read as "distro, distro, no fix released"
    assert "distro; distro, no fix released" in _annex_sec(annex, "cve")
    assert "distro, distro, no fix released" not in html and "distro, distro, no fix released" not in annex
    # the no-fix row is in the section and also listed in Appendix G
    assert "CVE-0000-0202" in sec
    # 0101 is a banner-only Acme row: possible (VULN-ACCURACY-29N), so never in page 4's counted table; the annex lists it
    # under its host's possible line and in Appendix H
    assert "CVE-0000-0101" not in sec[sec.index("<table"):sec.index("</table>")]
    assert "CVE-0000-0101" in _annex_sec(annex, "cve") and "CVE-0000-0101" in _annex_sec(annex, "h")
    appendix = _annex_sec(annex, "g")
    assert "CVE-0000-0202" in appendix


def test_a_skipped_lookup_says_why_in_the_cve_section(tmp_path, no_network):
    from scanengine import report
    ctx = _ctx(tmp_path, kb="absent")
    assert ctx["vulns"]["status"] == "skipped" and "scan update-kb" in ctx["vulns"]["note"]
    html = report.render_main(ctx)
    sec = _main_cves(html)
    # r7c: page 4 says page 2's plain why; the step's own words ("scan update-kb") are in the loopback annex's Appendix J
    assert "Not checked in this run. This step did not run in this scan." in sec and "scan update-kb" not in html
    assert "scan update-kb" in report.render_annex(ctx)


def test_a_run_from_before_the_vulns_step_has_no_cve_section(tmp_path):
    from scanengine import report
    from test_report_context import make_site, plant
    from scanengine.site import load_site
    make_site(tmp_path / "s")
    ctx = report.build_context(plant(tmp_path), load_site("lab", root=tmp_path / "s"), NOW)
    assert ctx["vulns"] is None and "Not checked in this run." in _main_cves(report.render_main(ctx))
    assert "tiles5" not in _main_cves(report.render_main(ctx))


def test_the_summary_counts_the_cves_and_the_banner_only_ones(tmp_path, no_network):
    points = _ctx(tmp_path)["summary_points"]
    # the tiers lead the point now: this run wrote vulns.json's `ruled_out` key, so the verdict on
    # every checked CVE comes first (the 6 rows: 3 distro, 2 banner, 1 unverified, + 1 CVE the
    # distro backport of 0204 rules out) and the counts this sentence always carried follow,
    # unchanged. Task 2 of docs/superpowers/plans/2026-11-16-vuln-tiers.md changed this line.
    # 4 -> 5 CVEs matched: CVE-0000-0202, the no-fix row, now counts
    # VULN-ACCURACY-29N: the 2 banner rows are possible (0101 the known-exploited one, first)
    assert ("Checked 7 CVEs against the services found: 3 confirmed, "
            "3 possible (listed apart, not counted), 1 ruled out by distro fixes; "
            "3 CVEs matched on 1 device (0 known-exploited matches); 3 possible, listed apart in "
            "Appendix H (1 known exploited, version banner only; 1 version banner only; "
            "1 distro-patched, unverified)") in points


# --- review wave (the reviewer 22:59 IST): five changes ---------------------------------------------------

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
UNVERIFIED = "distro-patched, unverified"


def _product_rule(rule_id):
    return next(r for r in rules_mod.load(CONFIG_DIR / "rules.yml").rules if r.id == rule_id)


def test_1_the_kev_banner_rule_ignores_distro_patched_unverified_rows():
    rule = _product_rule("vuln-kev-banner")
    unverified_kev = vdev({"kev": True, "confidence": "banner", "status": UNVERIFIED})
    banner_kev = vdev({"kev": True, "confidence": "banner", "status": "vulnerable"})
    assert rules_mod.evaluate([unverified_kev], [rule]) == []
    assert rules_mod.evaluate([banner_kev], [rule]) != []
    # an unverified row satisfies no vuln_* condition at all, whatever the rule asks
    for when in ({"vuln_kev": True}, {"vuln_confidence_in": ["banner"]}, {"vuln_epss_min": 0.0}):
        assert not rules_mod.matches(vdev({"kev": True, "epss": 0.9, "confidence": "banner",
                                           "status": UNVERIFIED}), when)


def _nofix(cve, cvss):
    return {"device": "192.0.2.21", "port": 22, "cve": cve, "cvss": cvss, "kev": False,
            "epss": None, "confidence": "distro", "status": "vulnerable, no fix released",
            "source": "oval"}


SSH_DEVICES = [{"id": "192.0.2.21", "ips": ["192.0.2.21"], "names": {},
                "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 9"}]}]


def test_2_a_no_fix_row_without_cvss_stays_in_the_main_tables_as_cvss_unknown(tmp_path,
                                                                              no_network):
    from scanengine import report
    from scanengine.report_vulns import vulns_context
    v = vulns_context([_nofix("CVE-0000-0501", None), _nofix("CVE-0000-0502", 5.0)],
                      SSH_DEVICES, stage=None)
    assert v["shown"] == 2 and "hidden_nofix" not in v
    assert [r["cve"] for r in v["appendix_nofix"]["rows"]] == ["CVE-0000-0501", "CVE-0000-0502"]
    row = next(r for r in v["by_cve"]["rows"] if r["cve"] == "CVE-0000-0501")   # sorts after 0502 (5.0)
    assert row["cvss"] is None
    assert row["cvss_label"] == "CVSS unknown"
    # one service holds both rows now: its highest known CVSS is 0502's (unknown never becomes low,
    # and never outranks a known score)
    assert v["by_device"]["rows"][0]["max_cvss_label"] == "5.0"
    only = vulns_context([_nofix("CVE-0000-0501", None)], SSH_DEVICES, stage=None)
    assert only["by_device"]["rows"][0]["max_cvss_label"] == "CVSS unknown"   # no known score at all
    ctx = _ctx(tmp_path)
    ctx["vulns"] = v
    html = report.render_main(ctx)
    sec = _main_cves(html)
    assert "CVE-0000-0501" in sec and "CVSS unknown" in sec


def test_3_unverified_rows_leave_the_cards_and_tables_for_an_appendix(tmp_path, no_network):
    from scanengine import report
    ctx = _ctx(tmp_path)
    v = ctx["vulns"]
    # VULN-ACCURACY-29N: Appendix H lists every possible row, one group per reason, KEV banner first
    assert v["unverified"] == 3
    assert [r["cves"] for r in v["appendix_unverified"]["rows"]] == [
        ["CVE-0000-0101"], ["CVE-0000-0102"], ["CVE-0000-0301"]]
    assert [r["reason"] for r in v["appendix_unverified"]["rows"]] == [
        "known exploited, version banner only: check first",
        "version banner only, vendor backports not checked: possible, needs a check",
        "the distribution has most likely patched it; not confirmed"]
    assert v["appendix_unverified"]["rows"][2]["product"] == "Apache httpd 9.9.9 ((Ubuntu))"
    assert v["appendix_unverified"]["rows"][2]["count"] == 1
    for table in ("by_device", "by_product", "by_cve"):
        assert all("unverified" not in " ".join(r["confidence"]) for r in v[table]["rows"]), table
    assert "192.0.2.30" not in json.dumps(v["cards"])
    html, annex = report.render_main(ctx), report.render_annex(ctx)
    sec = _main_cves(html)
    assert "3 possible, see Appendix H" in sec
    # out of the cards and the tables, where an unverified row is no finding, and out of no rule; the
    # annex's per-host view is the place for a possible CVE, so its id is there, as one group with its
    # ids, and Appendix H still lists the whole group.
    assert "CVE-0000-0301" not in _cve_tables(html)
    cve = _annex_sec(annex, "cve")
    hosts = cve[cve.index("CVEs by host"):]
    assert "CVE-0000-0301" in hosts and "possible (the distribution has most likely patched it; not confirmed), see list" in hosts
    appendix = _annex_sec(annex, "h")
    assert "CVE-0000-0301" in appendix and "most likely patched it" in appendix


def test_4_the_kb_date_line_is_in_vulns_json_and_the_cve_section(tmp_path, no_network):
    from vuln_fixture import KB_LINE
    from scanengine import report
    from scanengine.vulns import load_kb_as_of, load_vulns
    ctx = _ctx(tmp_path)
    run = tmp_path / "runs" / "lab" / "20261113_100000"
    data = json.loads((run / "vulns.json").read_text())
    kb = data["knowledge_base"]
    assert kb["line"] == KB_LINE
    assert kb["nvd"] == "2026-11-12" and kb["kev"] == "2026-11-10" and kb["epss"] == "2026-11-12"
    assert kb["oval"] == {"jammy-cve": "2026-11-11", "jammy-pkg": "2026-11-13"}
    assert load_kb_as_of(run) == kb and len(load_vulns(run)) == 6
    assert ctx["vulns"]["kb_as_of"] == KB_LINE
    assert KB_LINE in _main_cves(report.render_main(ctx))


def test_4_a_kb_without_some_feeds_says_not_loaded(tmp_path, no_network):
    from scanengine.vulnkb.store import VulnStore
    from scanengine.vulns import kb_as_of
    s = VulnStore(tmp_path / "kb.sqlite")
    s.initialize()
    kb = kb_as_of(s)
    s.close()
    assert kb["line"] == ("Knowledge base as of: NVD not loaded, OVAL not loaded, KEV not loaded, "
                          "EPSS not loaded")


def test_4_a_vulns_json_from_before_the_date_line_still_loads(tmp_path):
    from scanengine.vulns import load_kb_as_of, load_vulns
    (tmp_path / "vulns.json").write_text(json.dumps([_nofix("CVE-0000-0501", 9.0)]))
    assert [r["cve"] for r in load_vulns(tmp_path)] == ["CVE-0000-0501"]
    assert load_kb_as_of(tmp_path) is None


def test_5_a_rebuild_that_skips_the_step_sets_the_old_rows_aside(tmp_path, monkeypatch,
                                                                 no_network):
    import argparse
    from scanengine import cli, report
    from scanengine.run import RunState
    from test_report_context import make_site
    from scanengine.site import load_site
    sites = tmp_path / "sites"
    make_site(sites, name="lab")
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setattr(cli, "_oui_table", lambda path=None: {})
    run = plant_run(tmp_path / "runs" / "lab" / "20261113_100000")
    (run / "rules.yml").write_text((CONFIG_DIR / "rules.yml").read_text())
    RunState(id=run.name, range="192.0.2.0/24", profile="standard",
             started="2026-11-13T10:00:00+05:30", scanner_ip=None, privileged=False, stages={},
             state="done", site="lab").save(run)

    def rebuild():
        assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run), site=None)) == 0
        return {f["rule"] for f in json.loads((run / "findings.json").read_text())["findings"]}

    monkeypatch.setenv("SCAN_VULNKB", str(build_store(tmp_path / "kb.sqlite")))
    assert "vuln-kev-banner" in rebuild()                     # the first rebuild found the KEV row
    before = (run / "vulns.json").read_text()

    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path / "gone.sqlite"))
    fired = rebuild()
    assert not (run / "vulns.json").exists()
    assert (run / "vulns.stale.json").read_text() == before    # renamed, not deleted
    assert not any(r.startswith("vuln-") for r in fired)      # no vuln_* rule fires on stale rows
    inv = json.loads((run / "inventory.json").read_text())
    devices = inv["devices"] if isinstance(inv, dict) else inv
    assert all("vulns" not in d for d in devices)
    ctx = report.build_context(run, load_site("lab", root=sites), NOW)
    assert ctx["vulns"]["status"] == "skipped"
    html = report.render_main(ctx)
    sec = _main_cves(html)
    assert "Not checked in this run. This step did not run in this scan." in sec            # r7c: the plain why on page 4
    assert "no vulnerability knowledge base" in report.render_annex(ctx)                     # ... the step's own, in Appendix J
    assert "CVE-0000-0101" not in html


# --- silent-failure wave (audit items 12 and 13): "no rows" is not "nothing matched" -----------

def _done_vulns_run(tmp_path, hosts):
    """A run whose vulns step ran and finished, over `hosts`: run.json records the step, so the
    report has the stage counts to read."""
    from scanengine.analyse import analyse
    from scanengine.run import RunState, StageState
    from scanengine.vulns import run_vulns
    run = plant_run(tmp_path / "runs" / "lab" / "20261113_100000", hosts)
    res = run_vulns(run, inventory.build(run, {}, SCOPE), build_store(tmp_path / "kb.sqlite"))
    RunState(id=run.name, range="192.0.2.0/24", profile="standard",
             started="2026-11-13T10:00:00+05:30", scanner_ip="192.0.2.2", privileged=False,
             stages={"vulns": StageState(res.state, res.reason, counts=res.counts),
                     "analyse": StageState("done")}, state="done",
             finished="2026-11-13T10:30:00+05:30", site="lab").save(run)
    analyse(run, CONFIG_DIR, SCOPE, {}, "192.0.2.0/24", "standard")
    return run, res


def test_item12_the_vulns_step_counts_the_ports_with_nothing_to_match(tmp_path, no_network):
    """Every port nmap listed without a product string or a CPE was skipped by the lookup, and a
    reader has to be able to see that: the count is the step's own, in its own counts."""
    run, res = _done_vulns_run(tmp_path, {
        "192.0.2.10": [vport(80, "http", "Acme Widget", "1.2.3", ["cpe:/a:acme:widget:1.2.3"]),
                       vport(443, "https", "", "", []), vport(8080, "http-alt", "", "", [])],
        "192.0.2.40": [vport(9100, "jetdirect", "", "", [])]})
    assert res.state == "done"
    assert res.counts["services"] == 1 and res.counts["services_without_product"] == 3
    assert json.loads((run / "vulns.json").read_text())["vulns"]          # the one service matched


def test_item12_a_run_with_nothing_to_match_does_not_read_as_a_clean_negative(tmp_path,
                                                                              no_network):
    """-sV skipped for fragile hosts: the step is done with services 0, which used to print the
    same line as a run whose services were looked up and matched nothing."""
    from scanengine import report
    run, res = _done_vulns_run(tmp_path, {"192.0.2.40": [vport(9100, "jetdirect", "", "", [])]})
    assert res.state == "done" and res.counts["services"] == 0
    assert res.counts["services_without_product"] == 1
    ctx = report.build_context(run, _site(tmp_path), NOW)
    assert ctx["vulns"]["status"] == "done" and ctx["vulns"]["nothing_to_match"] is True
    html = report.render_main(ctx)
    sec = _main_cves(html)
    assert "Nothing to match: no service in this run has a product string or CPE." in sec
    assert "No CVE in the knowledge base matched" not in sec


def test_item12_a_run_that_matched_nothing_still_reads_as_a_negative(tmp_path, no_network):
    """The other half: a service that was looked up and matched nothing keeps the clean line."""
    from scanengine import report
    run, _res = _done_vulns_run(tmp_path, {"192.0.2.50": [
        vport(443, "https", "Acme Gadget", "9", ["cpe:/a:acme:gadget:9"])]})
    ctx = report.build_context(run, _site(tmp_path), NOW)
    assert ctx["vulns"]["status"] == "done" and ctx["vulns"]["nothing_to_match"] is False
    html = report.render_main(ctx)
    sec = _main_cves(html)
    assert "No CVE in the knowledge base matched a service found in this run." in sec
    assert "Nothing to match" not in sec


def test_item13_the_three_answers_a_vulns_json_can_give(tmp_path):
    """No file, a file that is not readable, and a file that reads: three facts, three answers."""
    from scanengine.vulns import UNREADABLE, load_kb_as_of, load_vulns
    assert load_vulns(tmp_path) is None                       # this run never looked anything up
    (tmp_path / "vulns.json").write_text('{"knowledge_base": {"nvd": "2026-11')   # torn mid-write
    assert load_vulns(tmp_path) is UNREADABLE
    assert load_kb_as_of(tmp_path) is None                    # a caller that only wants a dict
    (tmp_path / "vulns.json").write_text(json.dumps({"knowledge_base": {}, "vulns": []}))
    assert load_vulns(tmp_path) == [] and load_kb_as_of(tmp_path) == {}
    (tmp_path / "vulns.json").write_text('{"knowledge_base": {"nvd": "2026-11-13"}}')
    assert load_vulns(tmp_path) is None                       # reads, but holds no rows


def test_item13_unreadable_rows_attach_no_claim_and_the_report_says_unreadable(tmp_path,
                                                                               no_network):
    """A truncated vulns.json used to read as "no CVEs at all": no key on any device, no vuln_*
    rule, and a CVE section that said the lookup had not happened."""
    from scanengine import report
    from scanengine.analyse import analyse
    from scanengine.run import RunState, StageState
    from scanengine.vulns import UNREADABLE, load_vulns, run_vulns
    run = plant_run(tmp_path / "runs" / "lab" / "20261113_100000")
    res = run_vulns(run, inventory.build(run, {}, SCOPE), build_store(tmp_path / "kb.sqlite"))
    (run / "vulns.json").write_text('{"vulns": [{"device": "192.0.2.')     # the tail never written
    RunState(id=run.name, range="192.0.2.0/24", profile="standard",
             started="2026-11-13T10:00:00+05:30", scanner_ip="192.0.2.2", privileged=False,
             stages={"vulns": StageState(res.state, res.reason, counts=res.counts),
                     "analyse": StageState("done")}, state="done",
             finished="2026-11-13T10:30:00+05:30", site="lab").save(run)
    assert load_vulns(run) is UNREADABLE
    analyse(run, CONFIG_DIR, SCOPE, {}, "192.0.2.0/24", "standard")        # never raises
    devices = json.loads((run / "inventory.json").read_text())
    assert all("vulns" not in d for d in devices)
    fired = [f["rule"] for f in json.loads((run / "findings.json").read_text())["findings"]]
    assert not any(r.startswith("vuln-") for r in fired)
    ctx = report.build_context(run, _site(tmp_path), NOW)
    assert ctx["vulns"]["unreadable"] is True
    html = report.render_main(ctx)
    sec = _main_cves(html)
    assert "Not checked in this run. This step&#39;s results could not be read." in sec     # r7c: page 2's own why (escaped)
    assert "Vulnerability step: vulns.json" in report.render_annex(ctx)
    assert "not looked up" not in sec


def test_the_stage_counts_rows_as_the_headline_does_when_one_cve_is_on_many_hosts():
    # NEXT 70 review M1: one CVE on three hosts is 3 matches; the stage must not also show "1",
    # which a reader would take for a second, smaller CVE count beside "3 CVEs matched"
    from scanengine.report_vulns import summary_point, vuln_totals, vulns_context
    from scanengine.vulns import STAGE_TOTALS
    rows = [{"device": f"192.0.2.{i}", "port": 22, "cve": "CVE-0000-0201", "cvss": 7.5, "kev": False,
             "epss": None, "confidence": "distro", "status": "vulnerable", "source": "nvd"}
            for i in (10, 11, 12)]
    devices = [{"id": f"192.0.2.{i}", "ips": [f"192.0.2.{i}"], "names": {},
                "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH"}]}
               for i in (10, 11, 12)]
    stage = {k: vuln_totals(rows, devices, [])[k] for k in STAGE_TOTALS}
    assert stage == {"matches": 3, "kev": 0, "likely": 0, "possible": 0, "ruled_out": 0}
    v = vulns_context(rows, devices, None, None, [])
    assert v["shown"] == stage["matches"] and "3 CVEs matched" in summary_point(v)
    assert "cves" not in STAGE_TOTALS
