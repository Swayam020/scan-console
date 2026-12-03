"""NEXT 467: the /ui target-name panel itself, run in node on the shipped files.

app/static/ui/pages/targets.js draws the old run page's Targets panel (deleted with the old pages, NEXT 458a):
the warning "N target name(s) got no scan: name (reason)", the five-column table (name, addresses scanned,
resolved, accepted by, addresses not probed) and the refused table; with names but none refused, the old quiet line.
Every value is client-reported text and goes through esc() — a name is never markup. feed.js hands the panel rows
only in the analyst shape; on the LAN shape the meta lists are empty whatever the snapshot carried, and
targetsHTML draws nothing. Synthetic data only: made-up example.com names and 192.0.2.x addresses.
"""
import json
import subprocess
from pathlib import Path

import pytest

import test_ui_settings_static as sts

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
TARGETS_JS = UI / "pages" / "targets.js"
FRAME = UI / "frame.js"


def _node(src):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", src], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def _html(meta):
    src = f"""
globalThis.document = {{ querySelector: () => null }};   // model.js reads the scan-shape meta at import (as its other node tests)
const T = await import({json.dumps(TARGETS_JS.as_uri())});
console.log(JSON.stringify(T.targetsHTML({json.dumps(meta)})));
"""
    return _node(src)


PORTAL = "target-467-portal.example.com"
MAIL = "target-467-mail.example.com"
GONE = "target-467-gone.example.com"
V6 = "target-467-v6.example.com"

META = {
    "targets": [
        {"name": PORTAL, "addresses": ["192.0.2.20", "192.0.2.21"],
         "resolved": "17 Nov 2020, 10:02", "resolved_exact": "17 Nov 2020, 10:02:15",
         "matched": "192.0.2.0/24",
         "refused": [{"address": "192.0.2.99", "reason": "outside the approved range"}]},
        {"name": MAIL, "addresses": ["192.0.2.25"], "resolved": "", "resolved_exact": "",
         "matched": "", "refused": []},
    ],
    "targets_refused": [
        {"name": GONE, "reason": "no address inside the approved scope"},
        {"name": V6, "reason": "IPv6 is not scanned"},
    ],
}


@sts.needs_node
def test_the_panel_draws_every_name_its_addresses_and_the_refused_ones():
    """Each row the old page drew: the name, the addresses scanned in the run's order, the resolved stamp (the
    exact one on hover), the scope.hosts entry that admitted it, and each refused address with the resolver's
    reason; then the warning and the refused table."""
    html = _html(META)
    assert 'id="targets"' in html and 'data-testid="targets"' in html
    assert PORTAL in html and MAIL in html
    assert "192.0.2.20, 192.0.2.21" in html and "192.0.2.25" in html
    assert "17 Nov 2020, 10:02" in html and 'title="17 Nov 2020, 10:02:15"' in html
    assert "matched <code>192.0.2.0/24</code>" in html
    assert "192.0.2.99" in html and "outside the approved range" in html
    assert (f"2 target names got no scan: {GONE} (no address inside the approved scope), "
            f"{V6} (IPv6 is not scanned).") in html
    assert "IPv6 is not scanned" in html
    # with refused names, the "every name resolved" line is the other case only
    assert "Every name target this run asked for resolved to an address it was allowed to probe." not in html


@sts.needs_node
def test_one_refused_name_says_one_target_name():
    html = _html({"targets": META["targets"], "targets_refused": META["targets_refused"][:1]})
    assert f"1 target name got no scan: {GONE} (no address inside the approved scope)." in html
    assert "1 target names" not in html


@sts.needs_node
def test_every_name_address_and_reason_is_escaped():
    """A name is client data, not markup: no value from run.json may become an element or an attribute."""
    html = _html({
        "targets": [{"name": '<img src=x onerror=alert(1)>', "addresses": ['"><b>192.0.2.30</b>'],
                     "resolved": '<i>x</i>', "resolved_exact": '" onmouseover="alert(2)',
                     "matched": '<b>match</b>',
                     "refused": [{"address": "<svg onload=x>", "reason": "<script>alert(3)</script>"}]}],
        "targets_refused": [{"name": "<script>alert(4)</script>", "reason": "<b>why</b>"}],
    })
    for raw in ("<img", "<b>", "</b>", "<svg", "<script>alert", "<i>x</i>"):
        assert raw not in html, raw
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;script&gt;alert(3)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(4)&lt;/script&gt;" in html
    assert "onmouseover=&quot;alert(2)" in html


@sts.needs_node
def test_names_but_none_refused_keep_the_old_quiet_line():
    html = _html({"targets": META["targets"], "targets_refused": []})
    assert "Every name target this run asked for resolved to an address it was allowed to probe." in html
    assert "got no scan" not in html and 'id="targets-refused"' not in html


@sts.needs_node
def test_a_run_with_no_names_draws_no_panel():
    """The range-only run, and every run written before name targets: the page is the page it was."""
    for meta in ({}, {"targets": [], "targets_refused": []}, {"targets": None, "targets_refused": None}):
        assert _html(meta) == "", meta


@sts.needs_node
def test_feed_js_keeps_the_panel_data_off_the_lan_shape():
    """feed.js is the second gate: the analyst shape keeps the shaped rows, the LAN shape keeps none even if a
    snapshot wrongly carried them, and junk reads as nothing."""
    def feed_meta(snap):
        src = f"""
globalThis.document = {{ querySelector: () => null }};   // model.js (imported by no one here) guards nothing; feed.js reads no DOM
const F = await import({json.dumps((UI / 'feed.js').as_uri())});
console.log(JSON.stringify(F.createFeed({{ snapshot: {json.dumps(snap)} }}).meta));
"""
        meta = _node(src)
        return meta["targets"], meta["targets_refused"]

    base = {"run": {"stage_order": []}, "targets": META["targets"], "targets_refused": META["targets_refused"],
            "events": []}
    targets, refused = feed_meta({**base, "shape": "analyst"})
    assert [t["name"] for t in targets] == [PORTAL, MAIL]
    assert targets[0]["refused"] == [{"address": "192.0.2.99", "reason": "outside the approved range"}]
    assert [r["name"] for r in refused] == [GONE, V6]
    targets, refused = feed_meta({**base, "shape": "lan"})
    assert targets == [] and refused == []
    junk = {"shape": "analyst", "events": [], "targets": [None, {"name": ""}, {"name": 5}],
            "targets_refused": [None, {"reason": "no name"}]}
    assert feed_meta(junk) == ([], [])


def test_the_live_view_mounts_the_panel():
    """The panel is drawn by the dashboard page (the /ui run view that History's "Open its dashboard" leads to),
    not left as a module nothing calls; on LAN it draws nothing because feed.js's meta lists are empty (the test
    above), which is the only gate it needs."""
    frame = FRAME.read_text()
    assert "import { targetsHTML } from './pages/targets.js';" in frame
    assert "${targetsHTML(feed.meta)}" in frame
