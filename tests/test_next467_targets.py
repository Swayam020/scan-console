"""NEXT 467 (REFUSED-NAMES-PORT-3D, Swayam 3 Dec "Port it to the new UI"): the old run page's target-name
panel, on the /ui run view, loopback only.

The old run page (app/web_runs.py `_target_rows`/`_refused_rows`, run.html #targets/#targets-refused, all deleted
by NEXT 458a) showed each name a run was pointed at: the addresses it resolved to in the run's scan order, when
they were resolved, the `scope.hosts` entry that admitted it, and the addresses the resolver refused with its
reasons; then the names that got no scan at all, as the warning "N target names got no scan: name (reason)".
The new console's Live view (the run's dashboard) carries the same panel, from run.json's `targets` /
`targets_refused` (kept by 458a).

Loopback only: the LAN view shows nothing new, and a name is client data — it never reaches the LAN body (or a log
line). The client report's method/scope section (§7) says which names were not scanned and why. Display only: no
change to which names or addresses get scanned.

Synthetic data only: made-up example.com names and RFC 5737 addresses.
"""
import json

from fastapi.testclient import TestClient

import test_report_context as rctx
from app.feedview import FileMemo, lan_view, snapshot
from app.main import create_app
from app.manager import ScanManager
from scanengine.report import render_main
from scanengine.site import load_site
import ui_fixture

SITE = ui_fixture.SITE
RUN = ui_fixture.THIS_RUN
RUNS = f"/api/runs/{SITE}/{RUN}/feed"

# every name carries this marker, so a test can search a whole body for it
PORTAL = "target-467-portal.example.com"
MAIL = "target-467-mail.example.com"
GONE = "target-467-gone.example.com"
V6 = "target-467-v6.example.com"

TARGETS = [
    {"name": PORTAL, "addresses": ["192.0.2.20", "192.0.2.21"], "resolved_at": "2020-11-17T10:02:15+05:30",
     "matched": "192.0.2.0/24", "refused": [{"address": "192.0.2.99", "reason": "outside the approved range"}]},
    {"name": MAIL, "addresses": ["192.0.2.25"], "resolved_at": "not a stamp", "matched": "", "refused": []},
]
REFUSED = [
    {"name": GONE, "reason": "no address inside the approved scope"},
    {"name": V6, "reason": "IPv6 is not scanned"},
]


def _plant(tmp_path, *, targets=TARGETS, refused=REFUSED):
    """One finished ui_fixture run whose run.json records these name targets (the engine's own shape,
    scanengine/resolve.Target.as_json, plus Targets.refused_names)."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    path = run_dir / "run.json"
    raw = json.loads(path.read_text())
    if targets is not None:
        raw["targets"] = targets
    if refused is not None:
        raw["targets_refused"] = refused
    path.write_text(json.dumps(raw, indent=1))
    return run_dir


def _snap(tmp_path, run_dir, *, lan=False):
    status = ScanManager(tmp_path / "runs").status(SITE, RUN)
    assert status is not None
    return snapshot(tmp_path / "runs", SITE, RUN, status, memo=FileMemo(), lan=lan,
                    sites_root=tmp_path / "sites")


# --- the snapshot: loopback carries the names, LAN never does ---------------------------------------

def test_the_loopback_snapshot_carries_each_name_target_and_the_refused_names(tmp_path):
    """Name, the addresses it resolved to in the run's order, when (and the exact stamp for the hover), the
    scope.hosts entry that admitted it, and the refused addresses with the resolver's reasons — as the old
    run page shaped its rows; then the names that got no scan, with why."""
    snap = _snap(tmp_path, _plant(tmp_path))
    assert snap["targets"] == [
        {"name": PORTAL, "addresses": ["192.0.2.20", "192.0.2.21"],
         "resolved": "17 Nov 2020, 10:02", "resolved_exact": "17 Nov 2020, 10:02:15",
         "matched": "192.0.2.0/24",
         "refused": [{"address": "192.0.2.99", "reason": "outside the approved range"}]},
        # a stamp this reader cannot parse prints the text run.json held, never a 500
        {"name": MAIL, "addresses": ["192.0.2.25"], "resolved": "not a stamp", "resolved_exact": "not a stamp",
         "matched": "", "refused": []},
    ]
    assert snap["targets_refused"] == [
        {"name": GONE, "reason": "no address inside the approved scope"},
        {"name": V6, "reason": "IPv6 is not scanned"},
    ]


def test_the_lan_snapshot_builds_no_target_rows_and_carries_no_name(tmp_path):
    """A name is client data: the LAN snapshot reads no target rows at all (not even shaped), so no name of
    run.json's targets can ride into a client body by accident."""
    snap = _snap(tmp_path, _plant(tmp_path), lan=True)
    assert snap["targets"] is None and snap["targets_refused"] is None
    assert "target-467" not in json.dumps(snap)


def test_lan_view_drops_the_target_keys_whole(tmp_path):
    """The allow-list copy has no `targets` key, whatever the snapshot carried, and no name text."""
    view = lan_view(_snap(tmp_path, _plant(tmp_path), lan=True))
    assert "targets" not in view and "targets_refused" not in view
    assert "target-467" not in json.dumps(view)


def test_junk_and_older_records_read_as_nothing(tmp_path):
    """run.json is a run folder's file: a torn or hand-edited record reads as no row for that entry, as every
    run file does here — never a 500, never a half row."""
    targets = [None, "x", {"name": ""}, {"name": 5},
               {"name": "target-467-ok.example.com", "addresses": ["192.0.2.30", 5, None],
                "resolved_at": 3, "matched": [], "refused": [None, 7,
                                                             {"address": "192.0.2.31", "reason": 8},
                                                             {"address": 9, "reason": "x"}]}]
    refused = [None, {"reason": "no name"}, {"name": ""},
               {"name": "target-467-bad.example.com", "reason": None}, 7]
    snap = _snap(tmp_path, _plant(tmp_path, targets=targets, refused=refused))
    assert snap["targets"] == [{"name": "target-467-ok.example.com", "addresses": ["192.0.2.30"],
                                "resolved": "", "resolved_exact": "", "matched": "",
                                "refused": [{"address": "192.0.2.31", "reason": ""},
                                            {"address": "", "reason": "x"}]}]
    assert snap["targets_refused"] == [{"name": "target-467-bad.example.com", "reason": ""}]
    # a key that is not a list at all is no row either (a hand-edited record is not a 500 on the feed)
    _plant(tmp_path / "odd", targets=5, refused={"name": "target-467-x.example.com"})
    snap = _snap(tmp_path / "odd", None)
    assert snap["targets"] == [] and snap["targets_refused"] == []


def test_a_range_only_run_has_no_target_rows(tmp_path):
    """Every run written before name targets, and every range-only run: the keys are there (the page reads
    them) and are empty, which draws nothing."""
    snap = _snap(tmp_path, _plant(tmp_path, targets=None, refused=None))
    assert snap["targets"] == [] and snap["targets_refused"] == []


# --- the feed route: the panel's data on loopback, nothing new on LAN -------------------------------

def _clients(tmp_path):
    app = create_app(tmp_path / "runs", tmp_path / "sites", port=8765)
    lan_app = create_app(tmp_path / "runs", tmp_path / "sites", lan_addr="192.0.2.50",
                         lan_password="pw", port=8765)
    lan = TestClient(lan_app, base_url="http://192.0.2.50:8765")
    lan.auth = ("x", "pw")
    return TestClient(app, base_url="http://127.0.0.1:8765"), lan


def test_the_loopback_feed_serves_the_panel_data_and_the_lan_feed_never_does(tmp_path):
    """The route the Live view reads from: the analyst body carries the rows; the LAN body has no such key and
    no name of the run's targets, on the wire as text."""
    _plant(tmp_path)
    client, lan = _clients(tmp_path)
    body = client.get(RUNS).json()
    assert [t["name"] for t in body["targets"]] == [PORTAL, MAIL]
    assert body["targets"][0]["refused"] == [{"address": "192.0.2.99", "reason": "outside the approved range"}]
    assert [r["name"] for r in body["targets_refused"]] == [GONE, V6]
    r = lan.get(RUNS)
    assert r.status_code == 200 and r.json()["shape"] == "lan"
    assert "targets" not in r.json() and "targets_refused" not in r.json()
    assert "target-467" not in r.text


# --- the client report's method/scope section -------------------------------------------------------

def _report_run(tmp_path, refused):
    run_dir = rctx.plant(tmp_path)
    path = run_dir / "run.json"
    raw = json.loads(path.read_text())
    raw["targets_refused"] = refused
    path.write_text(json.dumps(raw))
    return run_dir


def _site(tmp_path):
    rctx.make_site(tmp_path)
    return load_site(rctx.SITE, root=tmp_path)


def _method_page(html):
    start = html.index('id="method">')
    return html[start:html.index("</section>", start)]


def test_the_report_method_section_says_which_names_got_no_scan_and_why(tmp_path):
    """The client report's §7 carries the same sentence the console's panel heads with, name by name."""
    html = render_main(rctx.build_context(_report_run(tmp_path, [
        {"name": "target-467-gone.example.com", "reason": "no address inside the approved scope"},
        {"name": "target-467-v6.example.com", "reason": "IPv6 is not scanned"},
    ]), _site(tmp_path), rctx.NOW))
    method = " ".join(_method_page(html).split())
    assert ("2 target names got no scan: target-467-gone.example.com (no address inside the approved scope), "
            "target-467-v6.example.com (IPv6 is not scanned).") in method


def test_the_report_says_one_target_name_in_the_singular(tmp_path):
    html = render_main(rctx.build_context(_report_run(tmp_path, [
        {"name": "target-467-gone.example.com", "reason": "no address inside the approved scope"},
    ]), _site(tmp_path), rctx.NOW))
    assert ("1 target name got no scan: target-467-gone.example.com "
            "(no address inside the approved scope).") in " ".join(_method_page(html).split())


def test_a_name_is_escaped_in_the_report(tmp_path):
    """A name is client-reported text, never markup: the report escapes it like every other run-file value."""
    html = render_main(rctx.build_context(_report_run(tmp_path, [
        {"name": "<script>alert(1)</script>", "reason": "no address <b>inside</b> the approved scope"},
    ]), _site(tmp_path), rctx.NOW))
    assert "<script>alert" not in html and "<b>inside</b>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;b&gt;inside&lt;/b&gt;" in html


def test_a_report_for_a_run_with_no_names_says_nothing_about_names(tmp_path):
    html = render_main(rctx.build_context(rctx.plant(tmp_path), _site(tmp_path), rctx.NOW))
    assert 'id="targets-refused"' not in html and "target name" not in html


def test_the_method_context_carries_the_refused_names_shaped(tmp_path):
    """§7's data: the one sentence, built from name and reason, strings only, junk records dropped — and None for a
    run with none (no line), so a hand-edited run.json never reaches the page as engine text."""
    run_dir = _report_run(tmp_path, [None, {"reason": "no name"}, {"name": "n.example.com", "reason": 5}])
    site = _site(tmp_path)
    assert rctx.build_context(run_dir, site, rctx.NOW)["method"]["targets_refused_line"] == \
        "1 target name got no scan: n.example.com."
    plain = rctx.build_context(rctx.plant(tmp_path / "plain"), site, rctx.NOW)
    assert plain["method"]["targets_refused_line"] is None
