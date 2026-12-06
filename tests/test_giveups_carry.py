"""GIVEUP-1 task 4 (M2, SM1): a give-up follows the web carry chain like checked_in does (the value a
carried service copies). 457-DQ1-3D: a service the baseline gave up on is rescanned on every run,
so this chain only carries the value forward until that rescan answers it."""
import json
from types import SimpleNamespace

from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl
from scanengine import giveups, webcarry

URL = "http://192.0.2.2:80"
FPS = {URL: "fp"}


def _services(gave_up):
    rec = {"fingerprint": "fp", "checked_in": "20261113_100000",
           "checked_at": "2026-11-13T10:00:00+05:30", "carried_from": None}
    return {URL: rec | ({} if gave_up == "absent" else {"gave_up": gave_up})}


def test_baseline_reader_keeps_the_gave_up_value(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")], services=_services(True))
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert why is None and base.services[URL]["gave_up"] is True


def test_baseline_without_gave_up_reads_not_known(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")], services=_services("absent"))
    base, _ = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                     scope_sha256=SCOPE)
    assert base.services[URL]["gave_up"] is None


def test_scanned_service_starts_unknown_and_carried_copies_the_baseline():
    plan = webcarry.Plan(scan=[], carried=[URL])
    base = SimpleNamespace(run_id="run1", services={URL: {"checked_in": "run0", "checked_at": "t",
                                                          "gave_up": True}})
    out = webcarry.service_records("run2", "t2", FPS, plan, base)
    assert out[URL]["gave_up"] is True and out[URL]["carried_from"] == "run1"
    out = webcarry.service_records("run2", "t2", FPS, webcarry.Plan(scan=[URL], carried=[]), None)
    assert out[URL]["gave_up"] is None


def test_two_hop_carry_run1_gave_up_run2_carried_run3_still_shows_the_gap(tmp_path):
    # run 1: nuclei gave up on the service; its record says so
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")], services=_services(True))
    base1, _ = webcarry.load_baseline(current(tmp_path, "20261113_105900"), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                      scope_sha256=SCOPE)
    # run 2 carries it: its own web-services.json copies the value; its gave_up_hosts does not list it
    run2 = webcarry.service_records("20261113_110000", "t2", FPS,
                                    webcarry.Plan(scan=[], carried=[URL]), base1)
    assert run2[URL]["gave_up"] is True
    make_run(tmp_path, "20261113_110000", httpx=[hx()], nuclei=[nl("a")], services=run2,
             started="2026-11-13T11:00:00+05:30")
    # run 3 baselines on run 2 and still sees the gap
    base2, why = webcarry.load_baseline(current(tmp_path, "20261113_120000"), "192.0.2.0/29",
                                        "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert why is None and base2.run_id == "20261113_110000"
    assert base2.services[URL]["gave_up"] is True


def test_finish_web_marks_scanned_services_and_counts_carried_gaps(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    carried_gap, carried_unknown, scanned = ("http://192.0.2.2:80", "http://192.0.2.3:80",
                                             "http://192.0.2.4:80")
    (d / "web-services.json").write_text(json.dumps({
        carried_gap: {"carried_from": "r1", "gave_up": True},
        carried_unknown: {"carried_from": "r1", "gave_up": None},
        scanned: {"carried_from": None, "gave_up": None}}))
    (d / "web-pass-a.log").write_text("Skipped 192.0.2.4:80 from target list as found unresponsive 30 times\n")
    (d / "ports.json").write_text("{}")
    c = giveups.stage_counts(d, "web", {"nuclei": {"version": "3.11.1"}})
    saved = json.loads((d / "web-services.json").read_text())
    assert saved[scanned]["gave_up"] is True
    assert c["gave_up"] == 1 and c["gave_up_carried"] == 1 and c["gave_up_unknown_carried"] == 1
    rows = {(r["ip"], r["port"]): r for r in c["gave_up_hosts"]}
    assert rows[("192.0.2.2", 80)]["carried_from"] == "r1" and "carried_from" not in rows[("192.0.2.4", 80)]


def test_a_checked_clean_scanned_service_is_false_and_a_version_mismatch_leaves_it_unknown(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    (d / "web-services.json").write_text(json.dumps({URL: {"carried_from": None, "gave_up": None}}))
    (d / "web-pass-a.log").write_text("[INF] fine\n")
    (d / "ports.json").write_text("{}")
    giveups.stage_counts(d, "web", {"nuclei": {"version": "3.11.1"}})
    assert json.loads((d / "web-services.json").read_text())[URL]["gave_up"] is False
    (d / "web-services.json").write_text(json.dumps({URL: {"carried_from": None, "gave_up": None}}))
    giveups.stage_counts(d, "web", {"nuclei": {"version": "9.9.9"}})
    assert json.loads((d / "web-services.json").read_text())[URL]["gave_up"] is None
