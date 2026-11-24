"""Z0 follow-up (a): the unclassified page gives a host the scanner judged fragile the same advice
the report does (scanengine.unclassified.suggest with the run's auto set, minus the addresses the
site's own scope.fragile lists, as report.auto_rows): it says the host is treated as fragile
automatically and never offers scope.fragile. A run that never classified, or a malformed set,
keeps the old advice. RFC 5737 addresses only."""
import json
import re

from tests.test_web_unclassified import (UNCLASSIFIED_URL, UNKNOWN_CAM, DEVICES, RUN_ID, build,
                                         make_site, plant)
from scanengine.unclassified import AUTO_NOTE

# the two ways a suggestion offers scope.fragile (scanengine/unclassified.py); the page's own footer
# names the file for every run and is not advice about one device
OFFERS = ("or scope.fragile excuses it", "or move the host to scope.fragile")


def _block(html: str, device_id: str) -> str:
    start = html.index(f'data-suggestions="{device_id}"')
    nxt = re.search(r'data-(device|suggestions)="', html[start + 1:])
    return html[start: start + 1 + nxt.start()] if nxt else html[start:]


def _page(tmp_path, auto):
    runs_root, sites_root, client = build(tmp_path)
    make_site(sites_root)
    run_dir = plant(runs_root, RUN_ID, devices=DEVICES)
    if auto is not ...:
        state = json.loads((run_dir / "run.json").read_text())
        state["auto_fragile"] = auto
        (run_dir / "run.json").write_text(json.dumps(state))
    resp = client.get(UNCLASSIFIED_URL)
    assert resp.status_code == 200
    return _block(resp.text, UNKNOWN_CAM["id"])


def test_an_auto_fragile_host_is_told_it_is_treated_as_fragile_and_never_offered_scope_fragile(tmp_path):
    # the device's second address is the one the scanner judged
    block = _page(tmp_path, {"192.0.2.31": {"signature": "camera-maker", "why": "vendor"}})
    assert AUTO_NOTE in block
    assert not any(o in block for o in OFFERS)


def test_a_run_that_never_classified_keeps_the_scope_fragile_advice(tmp_path):
    for auto in (..., None, {}):
        block = _page(tmp_path / str(type(auto).__name__), auto)
        assert any(o in block for o in OFFERS) and AUTO_NOTE not in block


def test_a_malformed_set_keeps_the_old_advice_and_still_renders(tmp_path):
    for i, auto in enumerate((["192.0.2.31"], "192.0.2.31", 7)):
        block = _page(tmp_path / str(i), auto)
        assert any(o in block for o in OFFERS) and AUTO_NOTE not in block


def test_an_address_the_site_lists_itself_is_the_sites_not_auto(tmp_path):
    # 192.0.2.50 is in the site's scope.fragile (SCOPE_FILES); a device holding only that address
    # is the site's own fragile host, so the auto note does not apply to it
    runs_root, sites_root, client = build(tmp_path)
    make_site(sites_root)
    dev = {**UNKNOWN_CAM, "id": "192.0.2.50", "ips": ["192.0.2.50"]}
    run_dir = plant(runs_root, RUN_ID, devices=[dev])
    state = json.loads((run_dir / "run.json").read_text())
    state["auto_fragile"] = {"192.0.2.50": {"signature": "camera-maker", "why": "vendor"}}
    (run_dir / "run.json").write_text(json.dumps(state))
    block = _block(client.get(UNCLASSIFIED_URL).text, "192.0.2.50")
    assert AUTO_NOTE not in block


def test_a_site_that_will_not_load_still_renders_and_counts_every_auto_address(tmp_path):
    # no site list to subtract, so the auto address is the scanner's: the safe side
    runs_root, sites_root, client = build(tmp_path)
    d = make_site(sites_root)
    (d / "site.yml").write_text("name: [unclosed\n", encoding="utf-8")
    run_dir = plant(runs_root, RUN_ID, devices=DEVICES)
    state = json.loads((run_dir / "run.json").read_text())
    state["auto_fragile"] = {"192.0.2.31": {"signature": "camera-maker", "why": "vendor"}}
    (run_dir / "run.json").write_text(json.dumps(state))
    resp = client.get(UNCLASSIFIED_URL)
    assert resp.status_code == 200
    assert AUTO_NOTE in _block(resp.text, UNKNOWN_CAM["id"])
