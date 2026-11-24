"""Z0 Z6: `scan rebuild` judges a run by the auto-fragile set the run recorded (run.json
`auto_fragile`, Z5), so a rebuild keeps the inventory's fragile flag and the report's section, and
a recorded set that cannot be applied makes the rebuild refuse before it writes anything."""
import json

import pytest

from scanengine import cli
from scanengine.run import RunState
from test_cli import SITE, imported_run, rebuild_scopes, site  # noqa: F401 - `site` is a fixture

AUTO = "192.0.2.10"          # the harness's one device (192.0.2.10 + .11 share a MAC)
ENTRY = {"signature": "printer-port", "why": "TCP 9100 open"}


def record(run_dir, auto_fragile) -> None:
    raw = json.loads((run_dir / "run.json").read_text())
    raw["auto_fragile"] = auto_fragile
    (run_dir / "run.json").write_text(json.dumps(raw))


def devices(run_dir) -> list:
    return json.loads((run_dir / "inventory.json").read_text())


def test_a_rebuild_keeps_the_fragile_flag_of_an_auto_host(site, tmp_path, capsys):
    run_dir = imported_run(tmp_path)
    assert not any(d["fragile"] for d in devices(run_dir))        # the site lists nothing fragile
    record(run_dir, {AUTO: ENTRY})
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    [device] = [d for d in devices(run_dir) if AUTO in d["ips"]]
    assert device["fragile"] is True


def test_a_rebuild_keeps_the_recorded_set_in_run_json(site, tmp_path, capsys):
    """The report's section reads run.json; the rebuild's own run.json writes must not drop it."""
    run_dir = imported_run(tmp_path)
    record(run_dir, {AUTO: ENTRY})
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert RunState.load(run_dir).auto_fragile == {AUTO: ENTRY}


def test_both_rebuild_steps_get_the_scope_with_the_auto_set(site, tmp_path, monkeypatch, capsys):
    run_dir = imported_run(tmp_path)
    record(run_dir, {AUTO: ENTRY})
    scopes = rebuild_scopes(monkeypatch)
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert len(scopes) == 2
    assert all(s.auto_fragile == frozenset({AUTO}) and s.is_fragile(AUTO) for s in scopes)


@pytest.mark.parametrize("recorded", [None, {}])
def test_a_run_with_no_set_rebuilds_as_before(site, tmp_path, monkeypatch, capsys, recorded):
    run_dir = imported_run(tmp_path)
    record(run_dir, recorded)
    scopes = rebuild_scopes(monkeypatch)
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert scopes and all(s.auto_fragile == frozenset() for s in scopes)


@pytest.mark.parametrize("bad, said", [
    ({"192.0.2.010": ENTRY}, "192.0.2.010"),                 # not a strict dotted quad
    ({"2001:db8::1": ENTRY}, "2001:db8::1"),                 # not IPv4
    ({"192.0.2.0/24": ENTRY}, "192.0.2.0/24"),               # a range, not an address
    ({AUTO: "printer"}, AUTO),                               # an entry that is not a mapping
    ({AUTO: {"why": "TCP 9100 open"}}, "signature"),         # an entry with no signature
    ({AUTO: {"signature": "printer-port", "why": 7}}, "why"),
    ({AUTO: {"signature": "", "why": "TCP 9100 open"}}, "signature"),   # empty: says nothing
    ({AUTO: {"signature": "printer-port", "why": "  "}}, "why"),
    ([AUTO], "not a mapping"),                               # the set itself is not a mapping
    ("192.0.2.10", "not a mapping"),
])
def test_a_rebuild_refuses_a_recorded_set_it_cannot_apply(site, tmp_path, capsys, bad, said):
    run_dir = imported_run(tmp_path)
    (run_dir / "inventory.json").unlink()                    # a rebuild is what would rewrite it
    versions_before = (run_dir / "versions.json").read_bytes()
    record(run_dir, bad)
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 2
    err = capsys.readouterr().err
    assert "auto_fragile" in err and said in err and "Traceback" not in err
    assert "refusing to rebuild" in err
    assert not (run_dir / "inventory.json").exists()        # nothing analysed
    assert (run_dir / "versions.json").read_bytes() == versions_before   # nothing re-derived


def test_the_refusal_comes_before_the_steps_run(site, tmp_path, monkeypatch, capsys):
    run_dir = imported_run(tmp_path)
    record(run_dir, {"192.0.2.010": ENTRY})
    scopes = rebuild_scopes(monkeypatch)
    derived = []
    monkeypatch.setattr(cli.versions, "derive", lambda d: derived.append(d))
    assert cli.main(["rebuild", str(run_dir)]) == 2
    assert scopes == [] and derived == []


def test_run_scope_is_the_one_helper_and_cmd_rebuild_uses_it():
    """One helper builds a recorded run's scope (design RZ-1 (a)); a future resume calls it too."""
    import inspect
    source = inspect.getsource(cli.cmd_rebuild)
    assert "run_scope(" in source and "with_auto_fragile" not in source
    assert "narrowed(state.ranges)" not in source
