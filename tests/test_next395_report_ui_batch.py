"""Report/UI batch (pen approval 2 Dec, C3, display and report layer only; LIGHT-C3-2D): NEXT 395 (the gateway named from
what is known), 397 (no bare nmap service name as a label), 399 (the map tooltip stays on screen), 406 (a display-only brand,
"Camera or video recorder"), 408 (a network maker's device with every TCP port closed), 411 (Appendix J names the
unversioned services). None of them changes a role, a vendor or a fragile mark: the last test pins that. RFC 5737 only."""
import json

import pytest
import ui_fixture
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import needs_node
from test_report_plan_parity_node import _node_plan, _py_plan, _widen

from app.feedview import FileMemo, snapshot
from scanengine import report_plan


# --- 397: a CVE item on a port with no product never takes nmap's port-guessed service name as its software ---------------

def _plan_titles(tmp_path):
    run_dir, site = ui_fixture.plant(tmp_path, "full")
    _widen(run_dir)
    return run_dir, site


def test_397_python_item_on_a_product_less_port_reads_the_port_never_the_service_guess():
    devices = [{"id": "192.0.2.21", "ips": ["192.0.2.21"], "names": {"netbios": "APP01", "rdp": None, "tls": []},
                "ports": [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "", "version": "", "cpes": []}]}]
    rows = [{"device": "192.0.2.21", "port": 7800, "cve": "CVE-2026-3001", "cvss": 9.8, "kev": False,
             "confidence": "distro", "status": "vulnerable", "source": "oval"}]
    plan = report_plan.build_plan(devices, [], rows)
    [it] = [i for i in plan.items if i.kind == "vuln"]
    assert it.title == "Service on port 7800: 1 known vulnerability" and "jgroups" not in it.title and "jgroups" not in it.key
    assert it.devs == {"192.0.2.21": "APP01"}


@needs_node
def test_397_the_console_plan_and_the_report_plan_both_read_the_port(tmp_path):
    from app.manager import ScanManager
    run_dir, _ = _plan_titles(tmp_path)
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    snap = snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(), sites_root=tmp_path / "sites")
    js, py = _node_plan(tmp_path, snap), _py_plan(run_dir)
    jt = [i["title"] for i in js["items"] if i["kind"] == "vuln"]
    pt = [i.title for i in py.items if i.kind == "vuln"]
    assert any(t.startswith("Service on port 8081") for t in jt) and any(t.startswith("Service on port 8081") for t in pt)
    assert not any("http-proxy" in t for t in jt + pt)


# --- 395 / 406a / 408: the words analyse adds after every role step (scanengine/devicewords.py), display only ----------------

try:
    from scanengine import devicewords
except ImportError:              # RED before the module exists: each test fails on its own
    devicewords = None

GW_MAC = "00:1b:17:00:00:01"


def dev(ip, *, vendor="", macs=(), role="unknown", ports=(), likely=None, fragile=False):
    d = {"id": ip, "ips": [ip], "macs": list(macs), "vendor": vendor, "role": role, "fragile": fragile,
         "ports": [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": []} for p in ports],
         "names": {"netbios": None, "rdp": None, "tls": []}}
    if likely:
        d["role_likely"] = likely
    return d


GEAR = {"rule": "network-gear", "label": "Network equipment or IP phone (switch, router, access point or desk phone)",
        "why": "its network card was made by a maker of network equipment and office phones", "source": "IEEE OUI registry"}


def test_395_the_device_behind_the_acknowledged_gateway_mac_is_named_as_the_gateway():
    devs = [dev("192.0.2.1", vendor="Palo Alto Networks", macs=[GW_MAC], ports=[22, 80, 443], likely=GEAR, fragile=True),
            dev("192.0.2.2", vendor="Palo Alto Networks", macs=["00:1b:17:00:00:02"]),
            dev("192.0.2.3", vendor="Dell Inc.", macs=["00:11:22:00:00:03"], role="linux")]
    devicewords.apply(devs, {"authorisation": {"gateway_mac": GW_MAC.upper()}})
    assert devs[0]["gateway"] == "Firewall or router (Palo Alto Networks), this network's gateway"
    assert "gateway" not in devs[1] and "gateway" not in devs[2]


@pytest.mark.parametrize("record", [{}, {"authorisation": None}, {"authorisation": {"gateway_mac": None}},
                                    {"authorisation": {"gateway_mac": ""}}, {"authorisation": {"gateway_mac": ["x"]}},
                                    {"authorisation": "x"}])
def test_395_no_recorded_gateway_mac_names_no_gateway_never_a_guess(record):
    devs = [dev("192.0.2.1", vendor="Palo Alto Networks", macs=[GW_MAC], likely=GEAR)]
    devicewords.apply(devs, record)
    assert "gateway" not in devs[0]


def test_395_a_gateway_with_a_named_role_keeps_its_role_words_and_an_unknown_maker_is_not_named():
    devs = [dev("192.0.2.1", macs=[GW_MAC], role="linux"), dev("192.0.2.9", vendor="Unknown vendor", macs=["00:00:00:00:00:09"])]
    devicewords.apply(devs, {"authorisation": {"gateway_mac": GW_MAC}})
    assert devs[0]["gateway"] == "Linux server, this network's gateway"
    devs = [dev("192.0.2.9", vendor="Unknown vendor", macs=[GW_MAC])]
    devicewords.apply(devs, {"authorisation": {"gateway_mac": GW_MAC}})
    assert devs[0]["gateway"] == "Firewall or router, this network's gateway"


@pytest.mark.parametrize("vendor, brand", [("Aditya Infotech Ltd.", "CP Plus"), ("ADITYA INFOTECH LTD.", "CP Plus"),
                                           ("Prama Hikvision India Private Limited", "Hikvision"),
                                           ("Hangzhou Hikvision Digital Technology Co.,Ltd.", None), ("", None),
                                           ("Not Aditya Infotech", None)])
def test_406_a_maker_the_alias_table_lists_gets_a_display_brand_and_its_vendor_is_untouched(vendor, brand):
    devs = [dev("192.0.2.40", vendor=vendor, ports=[554])]
    devicewords.apply(devs, {})
    assert devs[0].get("brand") == brand and devs[0]["vendor"] == vendor


def test_406_the_gateway_words_name_the_brand_beside_the_maker():
    devs = [dev("192.0.2.1", vendor="Aditya Infotech Ltd.", macs=[GW_MAC])]
    devicewords.apply(devs, {"authorisation": {"gateway_mac": GW_MAC}})
    assert devs[0]["gateway"] == "Firewall or router (CP Plus, card maker Aditya Infotech Ltd.), this network's gateway"


def test_408_network_gear_with_no_open_tcp_port_says_no_management_is_reachable_from_here():
    devs = [dev("192.0.2.7", vendor="Juniper Networks", likely=dict(GEAR), fragile=True),
            dev("192.0.2.8", vendor="Juniper Networks", likely=dict(GEAR), ports=[22]),
            dev("192.0.2.9", vendor="Dell Inc.", likely={**GEAR, "rule": "pc-maker", "label": "PC, laptop or server"})]
    devicewords.apply(devs, {})
    why = devs[0]["role_likely"]["why"]
    # NEXT 510 (D8): the scan cannot know how the device is managed; it only knows no management port answered from here.
    assert why == ("it answers on the network but closed every TCP port the scan tried, so no management port answers from "
                   "this network; its network card was made by a maker of network equipment and office phones")
    assert "cloud" not in why and "separate network" not in why and "likely" not in why
    assert devs[0]["role_likely"]["label"] == GEAR["label"] and devs[0]["role_likely"]["rule"] == "network-gear"
    assert devs[1]["role_likely"]["why"] == GEAR["why"] and devs[2]["role_likely"]["why"] == GEAR["why"]


def test_the_words_change_no_role_vendor_fragile_mark_or_mac():
    import copy
    devs = [dev("192.0.2.1", vendor="Palo Alto Networks", macs=[GW_MAC], ports=[22, 80, 443], likely=dict(GEAR), fragile=True),
            dev("192.0.2.7", vendor="Juniper Networks", likely=dict(GEAR), fragile=True),
            dev("192.0.2.40", vendor="Aditya Infotech Ltd.", role="camera", ports=[554, 37777], fragile=True)]
    before = copy.deepcopy(devs)
    devicewords.apply(devs, {"authorisation": {"gateway_mac": GW_MAC}})
    keep = ("id", "ips", "macs", "vendor", "role", "fragile", "ports", "names")
    assert [{k: d[k] for k in keep} for d in devs] == [{k: d[k] for k in keep} for d in before]


# --- the report: p6 Type cell, Annex A maker, the camera words ----------------------------------------------------------------

def _report(tmp_path, devs):
    import test_next168_r2_guess as g
    from scanengine.report import render_annex, render_main
    ctx = g.ctx_of(tmp_path, devs)
    return g, render_main(ctx), render_annex(ctx)


def test_395_the_gateway_reads_its_words_in_the_p6_type_cell(tmp_path):
    import test_report_context as t
    gw = t.device("192.0.2.1", macs=[GW_MAC], netbios="EDGE1")
    gw |= {"vendor": "Palo Alto Networks", "role_likely": GEAR, "gateway": "Firewall or router (Palo Alto Networks), this network's gateway"}
    g, page, _ = _report(tmp_path, [t.AGENTED, gw])
    assert g.p6_row(page, "EDGE1")[2] == "Firewall or router (Palo Alto Networks), this network's gateway"


def test_406_annex_a_names_the_brand_beside_the_card_maker_and_a_camera_reads_camera_or_video_recorder(tmp_path):
    import test_report_context as t
    cam = dict(t.CAMERA) | {"vendor": "Aditya Infotech Ltd.", "brand": "CP Plus"}
    g, page, annex = _report(tmp_path, [t.AGENTED, cam])
    row = g.annex_row(annex, cam["id"])
    assert "Aditya Infotech Ltd. (CP Plus brand)" in row
    assert "Camera or video recorder" in row
    assert "Camera or video recorder" in g.text(g.section(page, "network"))


# --- the console: feedview's role patch carries gateway and brand (analyst view only), feed.js shows them ---------------------

FEED_HARNESS = r"""
const [, , root, snapPath] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
const fs = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const feed = createFeed({ snapshot: JSON.parse(fs.readFileSync(snapPath, 'utf8')) });
const out = {};
for (const id of JSON.parse(process.argv[4])) { const v = feed.device(id); out[id] = v && { role_label: v.role_label, brand: v.brand ?? null, likely: v.role_likely ? v.role_likely.label : null, vendor: v.vendor }; }
console.log(JSON.stringify(out));
"""


def _console(tmp_path, edit, ids, lan=False):
    import shutil
    import subprocess
    from app.manager import ScanManager
    from test_l98_js_modules_parse import NODE, NODE_BROKEN
    from test_report_plan_parity_node import UI, _edit
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir, "inventory.json", edit)
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    snap = snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(), sites_root=tmp_path / "sites")
    if lan:
        from app.feedview import lan_view
        snap = lan_view(snap)
    root = tmp_path / "ui"
    for rel in ("feed.js", "model.js", "catalog.js"):
        shutil.copy(UI / rel, root / rel) if root.exists() else (root.mkdir(), shutil.copy(UI / rel, root / rel))
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(FEED_HARNESS)
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed: {NODE_BROKEN}")
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), str(tmp_path / "snap.json"), json.dumps(ids)],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _mark(inv):
    a, b = inv[0], inv[1]
    a["gateway"] = "Firewall or router (Palo Alto Networks), this network's gateway"
    a["role"] = "unknown"
    a["role_likely"] = GEAR
    b["vendor"], b["brand"] = "Aditya Infotech Ltd.", "CP Plus"


@needs_node
def test_395_406_the_console_names_the_gateway_and_the_brand_in_the_analyst_view(tmp_path):
    inv = json.loads((ui_fixture.plant(tmp_path / "probe", "full")[0] / "inventory.json").read_text())
    ids = [inv[0]["id"], inv[1]["id"]]
    got = _console(tmp_path, _mark, ids)
    assert got[ids[0]]["role_label"] == "Firewall or router (Palo Alto Networks), this network's gateway"
    assert got[ids[0]]["likely"] is None                     # named, so no "Partially identified" guess beside it
    assert got[ids[1]]["brand"] == "CP Plus" and got[ids[1]]["vendor"] == "Aditya Infotech Ltd."


@needs_node
def test_395_406_the_lan_view_carries_neither(tmp_path):
    inv = json.loads((ui_fixture.plant(tmp_path / "probe", "full")[0] / "inventory.json").read_text())
    ids = [inv[0]["id"], inv[1]["id"]]
    got = _console(tmp_path, _mark, ids, lan=True)
    assert "gateway" not in got[ids[0]]["role_label"] and got[ids[1]]["brand"] is None


# --- analyse: wired after every role step; role, vendor, fragile marks and run.json byte-equal with and without it ---------

def _analysed(tmp_path, monkeypatch, *, words: bool, auth=True):
    import shutil
    from pathlib import Path
    from helpers import make_scope
    from vuln_fixture import plant_run, vport
    from scanengine import analyse as analyse_mod
    if not words:
        monkeypatch.setattr(analyse_mod.devicewords, "apply", lambda devices, record: devices)
    hosts = {"192.0.2.1": [vport(22, "ssh", "", "", []), vport(443, "https", "", "", [])],
             "192.0.2.7": [], "192.0.2.40": [vport(554, "rtsp", "", "", [])]}
    run = plant_run(tmp_path / "run", hosts)
    (run / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": f"00:1b:17:00:00:{n:02x}", "seen_by": "arp"}
                                                for n, ip in enumerate(hosts, 1)]))
    record = {"started": "2026-12-01T23:08:31+05:30"} | ({"authorisation": {"gateway_mac": GW_MAC}} if auth else {})
    (run / "run.json").write_text(json.dumps(record))
    cfg = tmp_path / "config"
    cfg.mkdir()
    repo = Path(__file__).resolve().parents[1]
    shutil.copy(repo / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns: []\n", encoding="utf-8")
    analyse_mod.analyse(run, cfg, make_scope(["192.0.2.0/24"], fragile=["192.0.2.40"]), {}, "192.0.2.0/24", "standard")
    return run, json.loads((run / "inventory.json").read_text()), (run / "run.json").read_bytes(), \
        json.loads((run / "findings.json").read_text())


def test_analyse_names_the_gateway_and_changes_nothing_a_probe_or_count_reads(tmp_path, monkeypatch):
    _, inv, rj, fd = _analysed(tmp_path / "a", monkeypatch, words=True)
    gw = next(d for d in inv if d["id"] == "192.0.2.1")
    assert gw["gateway"].endswith(", this network's gateway")
    with monkeypatch.context() as m:
        _, inv0, rj0, fd0 = _analysed(tmp_path / "b", m, words=False)
    keep = ("id", "ips", "macs", "vendor", "role", "fragile", "ports")
    assert [{k: d.get(k) for k in keep} for d in inv] == [{k: d.get(k) for k in keep} for d in inv0]
    assert rj == rj0 and [f["rule"] for f in fd["findings"]] == [f["rule"] for f in fd0["findings"]]


def test_analyse_with_no_recorded_gateway_mac_names_no_gateway(tmp_path, monkeypatch):
    _, inv, _, _ = _analysed(tmp_path, monkeypatch, words=True, auth=False)
    assert not any("gateway" in d for d in inv)


# --- 411: Appendix J names the services no CVE could be matched to, and why, and says what "possible" means -----------------

def _annex_j(tmp_path, devs, vulns_counts=None):
    import re
    import test_report_context as t
    from scanengine.report import build_context, render_annex
    from scanengine.run import StageState
    from scanengine.site import load_site
    import test_next168_r2_guess as g
    t.make_site(tmp_path)
    stages = dict(t.STAGES) | ({"vulns": StageState(state="done", counts=vulns_counts)} if vulns_counts else {})
    run = t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devs}), stages=stages)
    annex = render_annex(build_context(run, load_site(t.SITE, root=tmp_path), t.NOW))
    m = re.search(r'<section id="annex-j" class="page">(.*?)</section>', annex, re.S)
    return g.text(m.group(1))


def test_411_appendix_j_lists_each_unversioned_service_with_its_reason(tmp_path):
    import test_report_context as t
    bare = t.device("192.0.2.21", macs=["aa:00:00:00:00:21"], netbios="APP21", ports=[t.port(7800, service="jgroups")])
    named = t.device("192.0.2.22", macs=["aa:00:00:00:00:22"], netbios="WEB22",
                     ports=[t.port(443, service="https", product="nginx 1.24.0")])
    j = _annex_j(tmp_path, [t.CAMERA, bare, named], {"services": 1, "services_without_product": 2, "possible": 3})
    assert "Services no CVE could be matched to (no product name or CPE was read), 2:" in j
    assert "192.0.2.7:80/tcp http (nmap's name), fragile device: left alone, so its version was not read" in j
    assert "192.0.2.21:7800/tcp jgroups (nmap's name), the service named no product in what it answered" in j
    assert "192.0.2.22:443" not in j
    assert ("possible: CVEs whose product and version match upstream but that this scan could not confirm on the device "
            "(Appendix H lists each with its reason); they are never counted as found") in j


def test_411_more_than_the_cap_says_how_many_more_and_a_run_with_none_says_nothing(tmp_path):
    import test_report_context as t
    many = [t.device(f"192.0.2.{100 + n}", macs=[f"aa:00:00:00:01:{n:02x}"], netbios=f"H{n}", ports=[t.port(9000 + n)])
            for n in range(45)]
    j = _annex_j(tmp_path / "a", many)
    from scanengine import report
    assert f"and {45 - report.UNVERSIONED_SHOWN} more" in j and "possible:" not in j
    named = t.device("192.0.2.22", macs=["aa:00:00:00:00:22"], netbios="WEB22",
                     ports=[t.port(443, service="https", product="nginx 1.24.0")])
    assert "Services no CVE could be matched" not in _annex_j(tmp_path / "b", [named])


# --- 399: the map and Live tooltips stay inside the window and clear of the side panels, on every edge --------------------------

TIP_HARNESS = r"""
const [, , root, cases] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
const { tipSpot } = await import(root + '/model.js');
console.log(JSON.stringify(JSON.parse(cases).map((c) => tipSpot(c))));
"""

VW, VH, TW, TH = 1280, 800, 280, 120
DRAWER = {"left": 720, "top": 60, "right": 1280, "bottom": 800}        # the device panel, open on the right
SIDE = {"left": 0, "top": 0, "right": 220, "bottom": 800}              # the nav column on the left


def _spots(tmp_path, cases):
    import shutil
    import subprocess
    from test_l98_js_modules_parse import NODE, NODE_BROKEN
    from test_report_plan_parity_node import UI
    root = tmp_path / "ui"
    root.mkdir()
    for rel in ("feed.js", "model.js", "catalog.js"):
        shutil.copy(UI / rel, root / rel)
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "t.mjs").write_text(TIP_HARNESS)
    if not NODE:
        pytest.fail(f"node is needed: {NODE_BROKEN}")
    path, env = NODE
    full = [{"cx": c[0], "cy": c[1], "w": TW, "h": TH, "vw": VW, "vh": VH, "avoid": c[2]} for c in cases]
    r = subprocess.run([path, str(tmp_path / "t.mjs"), root.as_uri(), json.dumps(full)], capture_output=True, text=True,
                       env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _clear(spot, rects):
    l, t = spot["left"], spot["top"]
    inside = 8 <= l and l + TW <= VW - 8 and 8 <= t and t + TH <= VH - 8
    return inside and not any(l < r["right"] and l + TW > r["left"] and t < r["bottom"] and t + TH > r["top"] for r in rects)


@needs_node
def test_399_every_dot_near_any_edge_or_panel_gets_a_tooltip_in_view_and_clear_of_the_panels(tmp_path):
    cases = [(600, 300, []),                 # open ground: below and to the right, as before
             (1270, 300, []), (300, 790, []), (1270, 790, []), (2, 2, []),           # each window edge and corner
             (700, 300, [DRAWER]), (700, 760, [DRAWER]),                              # just left of the open panel
             (230, 300, [SIDE, DRAWER]), (230, 790, [SIDE, DRAWER])]                  # the left-most dot, both panels open
    got = _spots(tmp_path, cases)
    assert got[0] == {"left": 614, "top": 314}
    for (cx, cy, rects), spot in zip(cases, got):
        assert _clear(spot, rects), ((cx, cy), spot)
    assert got[5]["left"] + TW <= cases[5][0] and got[7]["left"] >= SIDE["right"]   # flipped left of the dot; never under the nav


@needs_node
def test_399_no_room_anywhere_still_keeps_it_in_the_window(tmp_path):
    wall = {"left": 0, "top": 0, "right": VW, "bottom": VH}
    spot, = _spots(tmp_path, [(1279, 799, [wall])])
    assert 8 <= spot["left"] <= VW - TW - 8 and 8 <= spot["top"] <= VH - TH - 8


def test_399_both_views_place_their_tooltip_with_the_helper():
    from test_report_plan_parity_node import UI
    for rel in ("dash/atlas/scene.js", "dash/flow-2d/main.js"):
        js = (UI / rel).read_text()
        assert "M.tipSpot(" in js and "innerWidth - 300" not in js, rel
        assert "M.TIP_AVOID" in js, rel


@pytest.mark.parametrize("value, want", [(8081, "8081"), (0, "0"), (-1, "—"), (True, "—"), (None, "—"), ("80", "—")])
def test_397_the_port_reads_as_model_js_porttext_does(value, want):
    from scanengine.report_plan import _port_text
    assert _port_text(value) == want
