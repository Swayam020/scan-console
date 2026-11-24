"""`vulns.hide_low_nofix` is retired: an old site.yml that still sets it loads, the CLI says once that
it does nothing, and the notice is never a doctor check (a check would reach the client report as a
gap through `pre_run_gaps`)."""
import json

import pytest
import yaml

from scanengine import cli, doctor, report
from scanengine.site import HIDE_LOW_NOFIX_GONE, SiteError, load_site
from test_cli import (DOCTOR_INFOS, SITE, approve, doctor_args, fresh_kb, run_args, stub_pipeline,
                      use_site)
from test_doctor import NOW, STANDARD
from test_site import make_site, site_config


def _site_with_vulns(root, block):
    """Load a lab site whose site.yml carries `vulns: <block>`; block may be null."""
    cfg = site_config("lab")
    cfg["vulns"] = block                           # set after the None-keys-are-absent pass
    make_site(root, "lab", config=cfg)
    return load_site("lab", root=root)


def _old_site(tmp_path, monkeypatch):
    """test_cli's lab site (every gate input faked), its site.yml then given the old `vulns:` key."""
    use_site(tmp_path, monkeypatch, load=False, infos=DOCTOR_INFOS)
    yml = tmp_path / "sites" / SITE / "site.yml"
    cfg = yaml.safe_load(yml.read_text())
    cfg["vulns"] = {"hide_low_nofix": True}
    yml.write_text(yaml.safe_dump(cfg))
    return load_site(SITE, root=tmp_path / "sites")


@pytest.mark.parametrize("block", [{"hide_low_nofix": True}, {"hide_low_nofix": False},
                                   {"hide_low_nofix": "no"}])
def test_an_old_site_with_the_key_still_loads_and_says_it_does_nothing(tmp_path, block):
    s = _site_with_vulns(tmp_path, block)
    assert s.notices == (HIDE_LOW_NOFIX_GONE,) and not hasattr(s, "vulns_hide_low_nofix")


def test_no_vulns_block_no_notice(tmp_path):
    assert _site_with_vulns(tmp_path, None).notices == ()


def test_an_unknown_vulns_key_is_refused_without_naming_the_old_key(tmp_path):
    with pytest.raises(SiteError) as exc:
        _site_with_vulns(tmp_path, {"hide_everything": True})
    assert "vulns: unknown key(s) hide_everything (vulns has no settings any more)" in str(exc.value)
    assert "known: hide_low_nofix" not in str(exc.value)


def test_a_vulns_block_that_is_not_a_mapping_is_still_refused(tmp_path):
    with pytest.raises(SiteError, match="vulns must be a mapping"):
        _site_with_vulns(tmp_path, [1])


def test_the_doctor_has_no_check_for_it(tmp_path):
    site = _site_with_vulns(tmp_path, {"hide_low_nofix": True})
    checks = doctor.check_site(site, now=NOW, selected=STANDARD, tools_infos=dict(DOCTOR_INFOS))
    assert not [c for c in checks if HIDE_LOW_NOFIX_GONE in c.detail]
    assert HIDE_LOW_NOFIX_GONE not in "\n".join(doctor.gap_lines(checks))


def test_a_run_on_an_old_site_records_no_gap_and_run_json_never_names_the_key(tmp_path, monkeypatch,
                                                                                 capsys):
    site = _old_site(tmp_path, monkeypatch)
    approve(site)
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    capsys.readouterr()
    assert cli.main(run_args()) == 0
    err = capsys.readouterr().err
    assert err.count(f"scan: note: {HIDE_LOW_NOFIX_GONE}") == 1
    run_dir = seen["ctx"].run_dir
    raw = (run_dir / "run.json").read_text()      # the report's method section reads only this file
    assert not [g for g in json.loads(raw)["pre_run_gaps"] if "hide_low_nofix" in g]
    assert "hide_low_nofix" not in raw


def test_scan_doctor_prints_the_notice(tmp_path, monkeypatch, capsys):
    _old_site(tmp_path, monkeypatch)
    capsys.readouterr()
    cli.main(doctor_args())
    cap = capsys.readouterr()
    assert f"scan: note: {HIDE_LOW_NOFIX_GONE}" in cap.err
    assert "hide_low_nofix" not in cap.out


def test_a_rendered_report_on_an_old_site_never_names_the_key(tmp_path):
    from test_m5b_integration import _ctx
    html = report.render_html(_ctx(tmp_path, vulns_block={"hide_low_nofix": True}))
    assert "hide_low_nofix" not in html


def test_scan_doctor_json_carries_the_notice_under_its_own_key(tmp_path, monkeypatch, capsys):
    # NEXT 70 (b): the console reads it; never a check, never in pre_run_gaps
    _old_site(tmp_path, monkeypatch)
    capsys.readouterr()
    cli.main([*doctor_args(), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["notices"] == [HIDE_LOW_NOFIX_GONE]
    assert not [g for g in doc["pre_run_gaps"] if HIDE_LOW_NOFIX_GONE in g]
    assert not [c for c in doc["checks"] if HIDE_LOW_NOFIX_GONE in (c.get("detail") or "")]


def test_scan_doctor_json_on_a_current_site_has_no_notices(tmp_path, monkeypatch, capsys):
    from test_cli import use_site
    use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    capsys.readouterr()
    cli.main([*doctor_args(), "--json"])
    assert json.loads(capsys.readouterr().out)["notices"] == []
