"""NEXT 302 (GO-RECS-30N; spec /data/agentic/briefs/next302/SPEC.md with the pen's rulings, DECIDE-NIGHT-30N item 4): a device no
role rule names this run, that an earlier scan of the same site identified (matched by MAC), gets that identification back as a
LABEL in role_likely (rule "earlier:<role>"), worded "Identified as <label> in the scan of 30 Nov, 15:26. This scan did not see
enough to confirm it." `role` stays "unknown": counts, filters, findings, the fragile set, the probe plan and the report (LAN) read
what they read today.
Rulings pinned here: the source is only an earlier run's confirmed `role`, never its role_likely or an earlier "earlier:" label;
same site folder only, a symlinked run folder skipped, earlier files read tolerantly; a port-hint likely rule this run keeps its
role_likely; labels on fragile devices and without the fragile judgement too (Q1). RFC 5737 addresses, synthetic MACs."""
import json
import re
import os
from pathlib import Path

import pytest

from scanengine import earlier_roles, likely_roles, roles

SITE_RUNS = "runs/lab"
NOW = "20261201_090000"
NO_MAKER_MAC = "00:00:5e:00:00:27"    # universally administered, a prefix no test maker or likely rule names
PC_MAC = "00:1b:21:00:00:25"          # a universally administered MAC (Intel's prefix)


def _run(root, rid, devices, *, run_json=True, raw=None):
    d = Path(root) / SITE_RUNS / rid
    d.mkdir(parents=True, exist_ok=True)
    (d / "inventory.json").write_text(raw if raw is not None else json.dumps(devices))
    if run_json:
        (d / "run.json").write_text(json.dumps({"id": rid, "range": "198.51.100.0/24", "profile": "standard", "state": "stopped"}))
    return d


def _d(ip, macs=(PC_MAC,), role="unknown", likely=None, fragile=False):
    out = {"id": ip, "ips": [ip], "macs": list(macs), "role": role, "fragile": fragile, "ports": []}
    if likely:
        out["role_likely"] = likely
    return out


MAKER = {"rule": "intel-pc", "label": "PC, laptop or server", "why": "w", "source": "s"}     # a maker-only rule (no port hint)
PORTY = {"rule": "rtsp-camera", "label": "Camera or recorder", "why": "w", "source": "s"}    # a port-hint rule


def _apply(root, devices, port_hints=frozenset({"rtsp-camera"})):
    now = Path(root) / SITE_RUNS / NOW
    now.mkdir(parents=True, exist_ok=True)
    earlier_roles.assign(devices, now, port_hint_rules=port_hints)
    return devices


def test_a_an_earlier_windows_fills_a_device_with_no_guess_and_role_stays_unknown(tmp_path):
    # (the 21:53 shape itself, a PC with a maker guess, is now test_r3_analyse_keeps_the_maker_guess_over_an_earlier_os_role)
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])                     # r3: no guess of its own this run
    assert cur["role"] == "unknown"
    assert cur["role_likely"] == {"rule": "earlier:windows", "label": "Windows computer",
                                  "why": "Identified as Windows computer in the scan of 30 Nov, 15:26. This scan did not see enough to confirm it.",
                                  "source": "scan 20261130_152600"}
    assert roles.role(cur) == "unknown" and roles.role_or_guess(cur) == "unknown"      # the report's cell never reads it


def test_a_device_with_no_guess_gets_the_earlier_identification_too(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="printer")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.40")])                    # a new address, the same MAC
    assert cur["role_likely"]["rule"] == "earlier:printer" and cur["role_likely"]["label"] == "Printer"


def test_b_a_port_hint_this_run_keeps_its_own_guess(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="printer")])      # r4: a device type (an OS role never replaces any guess)
    (cur,) = _apply(tmp_path, [_d("192.0.2.25", likely=PORTY)])
    assert cur["role_likely"] == PORTY


def test_a_device_this_run_named_is_never_touched(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25", role="linux")])
    assert cur["role"] == "linux" and "role_likely" not in cur


@pytest.mark.parametrize("macs", [(), ("02:00:00:00:00:25",), ("not-a-mac",)])
def test_c_no_mac_a_private_mac_or_a_torn_one_gets_nothing(tmp_path, macs):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", macs=macs, role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25", macs=macs)])
    assert "role_likely" not in cur


def test_c_an_address_match_alone_is_nothing(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", macs=("00:1b:21:00:00:99",), role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur


def test_c_two_macs_matching_two_earlier_devices_with_different_roles_is_nothing(tmp_path):
    other = "00:1b:21:00:00:26"
    # r4 (review 8cfd0c83 M1): device types, so the maker guess is only kept by the fail-closed rule, not by r3's OS rule
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="printer"), _d("192.0.2.26", macs=(other,), role="camera")])
    _run(tmp_path, "20261129_100000", [_d("192.0.2.25", role="camera")])         # review S1: an older run never settles it
    (cur,) = _apply(tmp_path, [_d("192.0.2.25", macs=(PC_MAC, other), likely=MAKER)])
    assert cur["role_likely"] == MAKER                                # fails closed: this run's own guess stays


def test_c_any_shared_mac_matches(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", macs=("00:1b:21:00:00:30", PC_MAC), role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25", macs=("02:00:00:00:00:31", PC_MAC.upper()))])
    assert cur["role_likely"]["rule"] == "earlier:windows"


def test_d_the_lookback_stops_at_20_runs_and_30_days(tmp_path):
    _run(tmp_path, "20261110_080000", [_d("192.0.2.25", role="windows")])      # 21 runs back
    for k in range(20):
        _run(tmp_path, f"20261130_{10 + k:02d}0000", [_d("192.0.2.25")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur
    for p in (Path(tmp_path) / SITE_RUNS).iterdir():
        if p.name != NOW:
            for f in p.iterdir():
                f.unlink()
            p.rmdir()
    _run(tmp_path, "20261031_080000", [_d("192.0.2.25", role="windows")])      # 31 days back
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur
    _run(tmp_path, "20261102_080000", [_d("192.0.2.25", role="linux")])        # 29 days back
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert cur["role_likely"]["rule"] == "earlier:linux"


@pytest.mark.parametrize("raw", ["{not json", json.dumps({"devices": []}), json.dumps([1, "x", None]),
                                 json.dumps([{"macs": "00:1b:21:00:00:25", "role": "windows"}]),
                                 json.dumps([{"macs": [PC_MAC], "role": ["windows"]}]),
                                 "[" * 200000 + "]" * 200000])                  # review M2: too deep for json (RecursionError)
def test_d_a_broken_earlier_inventory_is_skipped_never_fatal(tmp_path, raw):
    _run(tmp_path, "20261130_200000", [], raw=raw)
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert cur["role_likely"]["rule"] == "earlier:windows"


def test_d_runs_without_run_json_later_ids_and_odd_names_are_not_read(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="windows")], run_json=False)
    _run(tmp_path, "20261201_100000", [_d("192.0.2.25", role="linux")])         # after this run
    _run(tmp_path, "notarun", [_d("192.0.2.25", role="printer")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur


def test_a_symlinked_run_folder_is_skipped_and_nothing_outside_the_site_is_read(tmp_path):
    outside = tmp_path / "elsewhere" / "20261130_152600"
    outside.mkdir(parents=True)
    (outside / "inventory.json").write_text(json.dumps([_d("192.0.2.25", role="windows")]))
    (outside / "run.json").write_text("{}")
    (tmp_path / SITE_RUNS).mkdir(parents=True)
    os.symlink(outside, tmp_path / SITE_RUNS / "20261130_152600")
    _run(tmp_path.parent / (tmp_path.name + "-other"), "20261130_160000", [_d("192.0.2.25", role="linux")])   # another site's folder
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur


def test_e_the_newest_identification_wins_and_unknown_runs_are_passed_over(tmp_path):
    _run(tmp_path, "20261129_100000", [_d("192.0.2.25", role="linux")])
    _run(tmp_path, "20261130_100000", [_d("192.0.2.25", role="windows")])
    _run(tmp_path, "20261130_200000", [_d("192.0.2.25"), _d("192.0.2.30", macs=("00:1b:21:00:00:30",), role="printer")])   # newest: not this one
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert cur["role_likely"]["rule"] == "earlier:windows" and "30 Nov, 10:00" in cur["role_likely"]["why"]


def test_ruling_a_guess_never_becomes_fact_through_repetition(tmp_path):
    """Only an earlier confirmed `role`: an earlier run's role_likely (a maker guess, or an earlier "earlier:" label) is never read."""
    _run(tmp_path, "20261130_100000", [_d("192.0.2.25", likely={"rule": "earlier:windows", "label": "Windows computer", "why": "w", "source": "s"})])
    _run(tmp_path, "20261130_120000", [_d("192.0.2.25", likely=MAKER)])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur


def test_q1_a_fragile_device_gets_the_label_and_stays_fragile(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="switch")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25", fragile=True)])
    assert cur["fragile"] is True and cur["role"] == "unknown" and cur["role_likely"]["label"] == "Network switch"


def test_a_site_role_with_no_listed_label_is_said_in_words_not_as_its_raw_id(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.25", role="badge-reader")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert cur["role_likely"]["label"] == "Badge reader"


def test_the_role_labels_are_the_consoles():
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "feed.js").read_text()
    for role_id, label in earlier_roles.ROLE_LABEL.items():
        assert f"'{role_id}': '{label}'" in js or f"{role_id}: '{label}'" in js, role_id


def test_the_reader_reads_role_never_role_likely_and_the_report_never_reads_it():
    src = (Path(earlier_roles.__file__)).read_text()
    code = "\n".join(line.split("#")[0] for line in src.splitlines())
    assert '.get("role")' in code and '"role_likely"' not in code.split("def _earlier_map")[1].split("\ndef ")[0]
    # merge of main into feat/report-v3 (NEXT 168 R2, LIKELY-IN-REPORT-30N; pen 13.3 lets a 302 label's why reach the client
    # report): report.py's code still never reads it; the one reader is report_main.type_guess, through roles.likely_role, for
    # the display cell only (counts keep reading roles.role)
    report = "\n".join(line.split("#")[0] for line in (Path(roles.__file__).parent / "report.py").read_text().splitlines())
    assert not re.search(r"\brole_likely\b|\blikely_role\b", report)      # likely_role_errors (the table's load errors) is another key
    main_src = (Path(roles.__file__).parent / "report_main.py").read_text()
    assert '"role_likely"' not in main_src and "likely_role(" in main_src.split("def type_guess")[1].split("\ndef ")[0]
    assert main_src.count("likely_role(") == 1


# == in analyse =====================================================================================================================

def test_analyse_labels_from_the_earlier_scan_and_every_other_file_is_byte_identical(tmp_path):
    from helpers import make_scope
    from scanengine.analyse import analyse
    from test_next275_gradual_roles import CONFIG, NO_SMB, OUI, plant

    hosts = {"192.0.2.25": (PC_MAC, [], None, None)}           # a thin scan: no port this run, the maker guess only
    outs = {}
    for case in ("without", "with"):
        root = tmp_path / case
        run_dir = plant(root, {n: "done" for n in NO_SMB}, hosts=hosts, order=NO_SMB)
        if case == "with":
            earlier = run_dir.parent / "20261130_152600"
            earlier.mkdir()
            (earlier / "inventory.json").write_text(json.dumps([_d("192.0.2.25", role="printer")]))   # r3: a device type replaces the maker guess
            (earlier / "run.json").write_text(json.dumps({"id": earlier.name, "range": "198.51.100.0/24"}))
        analyse(run_dir, CONFIG, make_scope(["192.0.2.0/24"]), OUI, "192.0.2.0/24", "standard")
        outs[case] = {n: (run_dir / n).read_text() for n in ("inventory.json", "findings.json", "rule-stats.json", "diff.json", "run.json")}
    for n in ("findings.json", "run.json"):
        assert outs["with"][n] == outs["without"][n], n
    # diff.json differs only by the carrynote reason: the earlier run (a stub run.json) now says why it is no baseline
    d_with, d_without = (json.loads(outs[c]["diff.json"]) for c in ("with", "without"))
    assert d_with.pop("previous_why") == "previous run not comparable: its run.json is unreadable"
    assert d_with == d_without
    # rule-stats.json stamps the wall-clock second it was written: equal apart from that one stamp (the two analyses can straddle a second)
    rs = {c: json.loads(outs[c]["rule-stats.json"]) for c in outs}
    for c in rs:
        rs[c].pop("generated")                           # rulestats.py: "generated": now_iso()
    assert rs["with"] == rs["without"]
    (w,), (wo,) = json.loads(outs["with"]["inventory.json"]), json.loads(outs["without"]["inventory.json"])
    assert wo["role"] == w["role"] == "unknown" and wo["role_likely"]["rule"] != "earlier:printer"
    assert w["role_likely"]["rule"] == "earlier:printer" and w["role_likely"]["source"] == "scan 20261130_152600"
    assert {k: v for k, v in w.items() if k != "role_likely"} == {k: v for k, v in wo.items() if k != "role_likely"}
    # review S3, as R2 + pen 13.3 left it (merge into feat/report-v3): the report's device table, built from both inventories,
    # differs only in the shown guess; the role every count reads stays unknown, and the guess is name + why only: never the
    # "earlier:" rule id or the earlier run's id (its source)
    from scanengine import report
    assert roles.role_or_guess(w) == roles.role_or_guess(wo) == "unknown"
    aw, awo = report._appendices([w]), report._appendices([wo])

    def no_guess(x):
        if isinstance(x, dict):
            return {k: no_guess(v) for k, v in x.items() if k != "guess"}
        return [no_guess(v) for v in x] if isinstance(x, (list, tuple)) else x
    assert no_guess(aw) == no_guess(awo)
    assert "earlier:" not in json.dumps(aw) and "20261130_152600" not in json.dumps(aw)
    assert '"name": "Printer"' in json.dumps(aw) and "Identified as Printer in the scan of 30 Nov, 15:26." in json.dumps(aw)


# == the console's drawer ===========================================================================================================

def test_the_drawer_says_earlier_scan_not_a_guess_before_the_why():
    """The drawer's words before a likely role's why (model.guessWords): an earlier identification is no maker guess."""
    import test_ui_settings_static as sts
    from test_uip_a3_one_stop_source_node import UI, _node
    if sts.NODE is None:
        pytest.skip("node")
    out = _node(f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
(async () => {{ const m = await import({json.dumps((UI / "model.js").as_uri())});
console.log(JSON.stringify([m.guessWords({{ rule: 'earlier:windows' }}), m.guessWords({{ rule: 'intel-pc' }}), m.guessWords({{ rule: 'earlier:x', stage: 'ports' }})]));
}})();""")
    assert out == ["From an earlier scan", "A guess", "From an earlier scan"]



@pytest.mark.parametrize("rid, read", [("20261101_090000", False), ("20261101_090001", True)])
def test_review_s2_exactly_30_days_back_is_not_read_a_second_less_is(tmp_path, rid, read):
    _run(tmp_path, rid, [_d("192.0.2.25", role="windows")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert ("role_likely" in cur) is read


def test_review_m1_a_symlinked_inventory_is_never_read(tmp_path):
    secret = tmp_path / "elsewhere" / "inv.json"
    secret.parent.mkdir()
    secret.write_text(json.dumps([_d("192.0.2.25", role="printer")]))
    run = _run(tmp_path, "20261130_152600", [])
    (run / "inventory.json").unlink()
    os.symlink(secret, run / "inventory.json")
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur


def test_review_n1_a_symlink_to_a_sibling_run_inside_the_site_is_skipped_too(tmp_path):
    real = _run(tmp_path, "20261120_100000", [_d("192.0.2.25", macs=("00:1b:21:00:00:77",), role="printer")])
    _run(tmp_path, "20261125_100000", [_d("192.0.2.25", role="linux")])
    os.symlink(real, tmp_path / SITE_RUNS / "20261130_152600")
    (real / "inventory.json").write_text(json.dumps([_d("192.0.2.25", role="windows")]))   # read only through the link's name
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert cur["role_likely"]["rule"] == "earlier:linux"


def test_review_m2_analyse_survives_any_error_in_the_lookback(tmp_path, monkeypatch):
    from helpers import make_scope
    from scanengine.analyse import analyse
    from test_next275_gradual_roles import CONFIG, NO_SMB, OUI, plant

    real = earlier_roles._earlier_map

    def boom(run):                                     # the first earlier run labels, the next one raises: a half-done lookback
        if run.name == "20261130_100000":
            raise RuntimeError("lookback")
        return real(run)
    monkeypatch.setattr(earlier_roles, "_earlier_map", boom)
    run_dir = plant(tmp_path, {n: "done" for n in NO_SMB}, hosts={"192.0.2.25": (PC_MAC, [], None, None),
                                                                  "192.0.2.26": ("00:1b:21:00:00:26", [], None, None),
                                                                  "192.0.2.27": (NO_MAKER_MAC, [], None, None)}, order=NO_SMB)
    for rid, devs in (("20261130_152600", [_d("192.0.2.26", macs=("00:1b:21:00:00:26",), role="printer"),
                                           _d("192.0.2.27", macs=(NO_MAKER_MAC,), role="printer")]),
                      ("20261130_100000", [_d("192.0.2.25", role="windows")])):
        (run_dir.parent / rid).mkdir()
        (run_dir.parent / rid / "inventory.json").write_text(json.dumps(devs))
        (run_dir.parent / rid / "run.json").write_text("{}")
    analyse(run_dir, CONFIG, make_scope(["192.0.2.0/24"]), OUI, "192.0.2.0/24", "standard")
    devs = {d["id"]: d for d in json.loads((run_dir / "inventory.json").read_text())}
    assert set(devs) == {"192.0.2.25", "192.0.2.26", "192.0.2.27"}
    for ip in ("192.0.2.25", "192.0.2.26"):            # each keeps this run's own guess: no half-done earlier label
        assert devs[ip]["role"] == "unknown" and devs[ip]["role_likely"] and not devs[ip]["role_likely"]["rule"].startswith("earlier:")
    # review c9aba613 S-A: a device with no guess of its own, labelled before the lookback raised, is left with no label at all
    assert devs["192.0.2.27"]["role"] == "unknown" and "role_likely" not in devs["192.0.2.27"]


def test_review_m1_an_inventory_linked_to_another_sites_run_is_never_read(tmp_path):
    other = tmp_path / "runs" / "other-site" / "20261130_120000"
    other.mkdir(parents=True)
    (other / "inventory.json").write_text(json.dumps([_d("192.0.2.25", role="printer")]))
    run = _run(tmp_path, "20261130_152600", [])
    (run / "inventory.json").unlink()
    os.symlink(other / "inventory.json", run / "inventory.json")
    (cur,) = _apply(tmp_path, [_d("192.0.2.25")])
    assert "role_likely" not in cur



# r3 (pen, DECIDE-NIGHT-30N item 12; NEXT 308): tonight's scan confirmed "linux" on network gear (Palo Alto, Ruckus, Cambium).
# An earlier OS role never replaces a guess this run already made (maker or port hint); it fills only a device with no guess.
GEAR = {"rule": "network-gear", "label": "Network equipment or IP phone (switch, router, access point or desk phone)",
        "why": "w", "source": "s"}                                    # likely-roles.yml's maker-only rule for Ruckus and the like
RUCKUS_MAC = "00:1b:21:00:00:40"                                   # the MAC's maker is not what is under test: the guess is


@pytest.mark.parametrize("os_role", ["linux", "windows"])
@pytest.mark.parametrize("guess", [GEAR, MAKER, PORTY])
def test_r3_an_earlier_os_role_never_replaces_this_runs_guess(tmp_path, os_role, guess):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.40", macs=(RUCKUS_MAC,), role=os_role)])
    (cur,) = _apply(tmp_path, [_d("192.0.2.40", macs=(RUCKUS_MAC,), likely=guess)])
    assert cur["role_likely"] == guess and cur["role"] == "unknown"


def test_r3_the_same_device_with_no_guess_gets_the_earlier_linux(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.40", macs=(RUCKUS_MAC,), role="linux")])
    (cur,) = _apply(tmp_path, [_d("192.0.2.40", macs=(RUCKUS_MAC,))])
    assert cur["role_likely"]["rule"] == "earlier:linux" and cur["role_likely"]["label"] == "Linux server"


@pytest.mark.parametrize("kind", ["printer", "camera", "firewall", "switch", "access-point", "nas"])
def test_r3_an_earlier_device_type_still_replaces_a_maker_guess(tmp_path, kind):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.40", macs=(RUCKUS_MAC,), role=kind)])
    (cur,) = _apply(tmp_path, [_d("192.0.2.40", macs=(RUCKUS_MAC,), likely=GEAR)])
    assert cur["role_likely"]["rule"] == f"earlier:{kind}"


def test_r3_an_older_run_never_fills_in_once_the_newest_named_an_os_role(tmp_path):
    _run(tmp_path, "20261130_152600", [_d("192.0.2.40", macs=(RUCKUS_MAC,), role="linux")])
    _run(tmp_path, "20261129_100000", [_d("192.0.2.40", macs=(RUCKUS_MAC,), role="switch")])   # older: the newest run decides
    (cur,) = _apply(tmp_path, [_d("192.0.2.40", macs=(RUCKUS_MAC,), likely=GEAR)])
    assert cur["role_likely"] == GEAR


def test_r3_analyse_keeps_the_maker_guess_over_an_earlier_os_role(tmp_path):
    from helpers import make_scope
    from scanengine.analyse import analyse
    from test_next275_gradual_roles import CONFIG, NO_SMB, OUI, plant

    run_dir = plant(tmp_path, {n: "done" for n in NO_SMB}, hosts={"192.0.2.25": (PC_MAC, [], None, None)}, order=NO_SMB)
    earlier = run_dir.parent / "20261130_152600"
    earlier.mkdir()
    (earlier / "inventory.json").write_text(json.dumps([_d("192.0.2.25", role="windows")]))
    (earlier / "run.json").write_text("{}")
    analyse(run_dir, CONFIG, make_scope(["192.0.2.0/24"]), OUI, "192.0.2.0/24", "standard")
    (dev,) = json.loads((run_dir / "inventory.json").read_text())
    assert dev["role"] == "unknown" and dev["role_likely"]["rule"] == "pc-nic"
