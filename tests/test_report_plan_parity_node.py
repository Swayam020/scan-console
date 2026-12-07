"""NEXT 168 (plan section 8 C2): the report's Fix-first plan (scanengine/report_plan.py) is the console's plan, item by item.

The real chain runs in node: feedview's snapshot of fixture runs (tests/ui_fixture.py: documentation ranges, made-up names) ->
the real feed.js createFeed -> the real plan.js buildPlan with the real model.js -> the real fix.js planData (the reach the
headline reads). Python builds its plan from the same run's own files. Order, keys, kinds, levels, known-exploited, confirmed,
devices, CVEs, titles and the reach steps must agree, and "open problems" is the plan's length on both sides (home.js)."""
import json
import shutil
from datetime import datetime, timezone
import subprocess
from pathlib import Path

import pytest
import ui_fixture
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

from app.feedview import FileMemo, snapshot
from app.manager import ScanManager
from scanengine import report, report_plan, report_vulns, vulns
from scanengine.rules import SEVERITIES

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)     # the report's "generated" stamp; no figure turns on it

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
FILES = ("feed.js", "model.js", "catalog.js", "pages/plan.js", "pages/fix.js", "pages/unconfirmed.js", "pages/where.js")
HARNESS = r"""
const [, , root, snapPath] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
const fs = await import('node:fs');
const snap = JSON.parse(fs.readFileSync(snapPath, 'utf8'));
const { createFeed } = await import(root + '/feed.js');
const model = await import(root + '/model.js');
const { buildPlan } = await import(root + '/pages/plan.js');
const { planData, view } = await import(root + '/pages/fix.js');
const feed = createFeed({ snapshot: snap });
const items = buildPlan(feed, model);
const d = planData(feed, model, 'all');
console.log(JSON.stringify({
  items: items.map((it) => ({ key: it.key, kind: it.kind, level: it.level ?? null, kev: !!it.kev, sure: !!it.sure, title: it.title,
    text: it.text, devs: [...it.devs.keys()], names: [...it.devs.values()], cves: [...it.cves], nofix: !!it.nofix })),
  info: items.info.map((it) => it.key),
  steps: d.steps.map((s) => ({ key: s.it.key, add: s.add, cum: s.cum })), all: d.all.size, kevN: d.kevN, kevHeld: d.kevHeld, kevOff: d.kevOff,
  kevPairs: items.kevPairs, kevPossible: items.kevPossible,
  head: view.head(d, { model, ui: { esc: (x) => String(x ?? '') }, where: 'w', he: '' }),
  why: view.why(d, { model, ui: { esc: (x) => String(x ?? ''), svgIcon: () => '', fmt: String } }),
}));
"""


def _node_plan(tmp_path, snap):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    for rel in FILES:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(UI / rel, root / rel)
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), str(tmp_path / "snap.json")],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _py_plan(run_dir):
    """The report's side, as build_context reads the run: run.json's stages, the inventory, the findings, the rows, and the
    vulnerability context's answer, through report_plan.plan_inputs (feedview's gates)."""
    run = report._run_state(run_dir)
    devices = json.loads((run_dir / "inventory.json").read_text())
    fdata = json.loads((run_dir / "findings.json").read_text())
    rows = vulns.load_vulns(run_dir)
    try:
        vctx = report_vulns.vulns_context(rows, devices, run.stages.get("vulns"),
                                          (vulns.load_kb_as_of(run_dir) or {}).get("line"), vulns.load_ruled_out(run_dir))
    except (KeyError, TypeError, ValueError, AttributeError):
        vctx = None
    view, shown_rows = report_plan.plan_inputs(run, devices, rows, vctx)
    return report_plan.build_plan(view, fdata.get("findings") if isinstance(fdata, dict) else fdata, shown_rows)


def _edit(run_dir, name, fn):
    data = json.loads((run_dir / name).read_text())
    fn(data)
    (run_dir / name).write_text(json.dumps(data))


def _stage(state, stage):
    def fn(run):
        run["stages"][stage]["state"] = state
    return fn


def _widen(run_dir):
    """More than the reach cap of fixes, and every branch of the plan: an info finding, a severity the engine does not
    know, a known-exploited rule, a banner finding a CVE match does not cover, a finding on a device the inventory lacks,
    an unscored match, a service with no product, a port the device does not list, a match on an unknown device."""
    inv = json.loads((run_dir / "inventory.json").read_text())
    next(d for d in inv if d["id"] == "192.0.2.21")["ports"].append(
        {"port": 8081, "proto": "tcp", "service": "http-proxy", "product": "", "version": "", "cpes": []})
    next(d for d in inv if d["id"] == "192.0.2.20")["names"] = {"netbios": None, "rdp": None, "tls": ["localhost.example"]}
    next(d for d in inv if d["id"] == "192.0.2.110")["names"] = {"netbios": "N" * 41, "rdp": None, "tls": []}
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    fdata = json.loads((run_dir / "findings.json").read_text())
    fl = fdata["findings"] if isinstance(fdata, dict) else fdata
    fl += [{"rule": "kev-exposed-admin", "severity": "critical", "title": "Admin page on a known-exploited product",
            "action": "Take the admin page off the network.", "devices": [{"id": "192.0.2.1", "name": "fw"}]},
           {"rule": "ntp-mode6", "severity": "info", "title": "NTP answers mode 6", "action": "Restrict NTP.",
            "devices": [{"id": "192.0.2.10", "name": "DC01"}]},
           {"rule": "odd-level", "severity": "severe", "title": "A level the engine does not know", "action": "Look.",
            "devices": [{"id": "192.0.2.20", "name": "x"}]},
           {"rule": "old-banner-telnet", "severity": "high", "title": "Telnet banner", "action": "Turn Telnet off.",
            "devices": [{"id": "192.0.2.200", "name": "sw"}]},
           {"rule": "ghost-host", "severity": "medium", "title": "A device no longer listed", "action": "Check it.",
            "devices": [{"id": "192.0.2.250", "name": "ghost-01"}]},
           {"title": "A finding with no rule", "severity": "low", "action": "Read it.", "devices": [{"id": "192.0.2.1"}]},
           {"rule": "rdp-nla-off", "severity": "medium", "title": "RDP without NLA", "action": "Require NLA.",
            "devices": [{"id": "192.0.2.10", "name": "DC01"}, {"id": "192.0.2.21", "name": "y"}]}]
    (run_dir / "findings.json").write_text(json.dumps(fdata))
    vdata = json.loads((run_dir / "vulns.json").read_text())
    # R0 carry (VULN-ACCURACY-29N on the base): a banner row is "possible" and never reaches a plan, so the not-confirmed rows
    # here are the one "likely" kind the lookup writes today, a VMSA product-build match
    base = {"source": "vmsa", "confidence": "product-build", "kev": False, "epss": 0.01, "status": "vulnerable", "nuclei_hint": False,
            "cvss_version": "3.1"}
    vdata["vulns"] += [{**base, "device": "192.0.2.1", "port": 443, "cve": "CVE-2026-3001", "cvss": None},
                       {**base, "device": "192.0.2.21", "port": 8081, "cve": "CVE-2026-3002", "cvss": 7.5, "kev": True},
                       {**base, "device": "192.0.2.21", "port": 9999, "cve": "CVE-2026-3003", "cvss": 5.0},
                       # a not-confirmed medium fix reaching 3 devices: it ranks AFTER the confirmed medium ones (2 devices)
                       {**base, "device": "192.0.2.10", "port": 9999, "cve": "CVE-2026-3003", "cvss": 5.0},
                       {**base, "device": "192.0.2.20", "port": 9999, "cve": "CVE-2026-3003", "cvss": 5.0},
                       {**base, "device": "192.0.2.21", "port": 8080, "cve": "CVE-2026-3004", "cvss": 9.1, "confidence": "distro"},
                       {**base, "device": "192.0.2.249", "port": 22, "cve": "CVE-2026-3005", "cvss": 9.9},
                       # one product, a confirmed MEDIUM row and a likely CRITICAL one: not confirmed at its worst level
                       {**base, "device": "192.0.2.1", "port": 22, "cve": "CVE-2026-3006", "cvss": 5.5, "confidence": "distro"},
                       {**base, "device": "192.0.2.1", "port": 22, "cve": "CVE-2026-3007", "cvss": 9.6},
                       {**base, "device": "192.0.2.1", "port": 22, "cve": "CVE-2026-3008", "cvss": 6.0, "confidence": "distro"},
                       # confirmed medium, then confirmed critical: confirmed at the worst level it reaches, so sure
                       {**base, "device": "192.0.2.21", "port": 22, "cve": "CVE-2026-3010", "cvss": 5.1, "confidence": "distro"},
                       {**base, "device": "192.0.2.21", "port": 22, "cve": "CVE-2026-3011", "cvss": 9.3, "confidence": "distro"}]
    (run_dir / "vulns.json").write_text(json.dumps(vdata))


LAN_KINDS = ("full", "web_kev", "web_kev_row", "web_kev_all", "web_kev_possible", "web_kev_banner", "web_kev_banner_other", "web_kev_banner_ruled", "web_kev_banner_offinv", "kb_nokev", "kb_nokev_empty", "string_tls")       # NEXT 354 MF1/MF2: the client's LAN feed carries kev (date) and cve


@needs_node
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("kind", ["full", "partial", "stopped_findings", "imported", "wide", "fragile_row", "versions_failed",
                                  "vulns_stopped", "vulns_partial", "kev_nofix", "web_kev", "web_kev_row", "web_kev_all", "web_kev_possible", "web_kev_banner", "web_kev_banner_other", "web_kev_banner_ruled", "web_kev_banner_offinv", "kb_nokev", "kb_nokev_empty", "kb_nokev_novulns", "string_tls"])
def test_report_plan_is_the_consoles_plan(tmp_path, kind, lan):
    if lan and kind not in LAN_KINDS:
        pytest.skip("the LAN variants are the NEXT 354 kinds")
    run_dir, _site = ui_fixture.plant(tmp_path, kind if kind in ui_fixture.KINDS else "full")
    if kind in ("wide", "fragile_row", "versions_failed"):
        _widen(run_dir)
    if kind == "string_tls":
        # NEXT 397 follow-up (nit N3): a malformed `tls` string is no certificate name on either side. feed.js bestName
        # guards it with Array.isArray, so a NetBIOS name still wins (192.0.2.20) and with no other name the console shows
        # the address (192.0.2.21) -- never the string's first letter, which the old report_plan.name_of quirk printed.
        def malformed_tls(inv):
            next(d for d in inv if d["id"] == "192.0.2.20")["names"] = {"netbios": "HOST5", "rdp": None, "tls": "abc"}
            next(d for d in inv if d["id"] == "192.0.2.21")["names"] = {"netbios": None, "rdp": None, "tls": "erp"}
        _edit(run_dir, "inventory.json", malformed_tls)
    if kind == "fragile_row":           # review M1: a fragile host's service never names its fix (no version probe)
        def fr(inv):
            d = next(x for x in inv if x["id"] == ui_fixture.FRAGILE_ID)
            d["ports"] = [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": "", "cpes": []}]
            d["names"] = {"netbios": "PLC-LINE1", "rdp": None, "tls": []}
        _edit(run_dir, "inventory.json", fr)
        _edit(run_dir, "vulns.json", lambda v: v["vulns"].append(
            {"device": ui_fixture.FRAGILE_ID, "port": 80, "cve": "CVE-2026-3009", "cvss": 8.1, "kev": False,
             "confidence": "authenticated", "status": "vulnerable", "source": "oval"}))
    if kind == "versions_failed":       # review M1: no product, no name from a versions step that failed
        _edit(run_dir, "run.json", _stage("failed", "versions"))
    if kind == "vulns_stopped":         # review M2: a vulns.json beside a stopped vulns step: no CVE fix
        _edit(run_dir, "run.json", _stage("stopped", "vulns"))
    if kind == "vulns_partial":         # re-read NIT 1: a partial vulns step still shows its rows
        _edit(run_dir, "run.json", _stage("partial", "vulns"))
    if kind == "kev_nofix":             # NEXT 325b: a known-exploited CVE with no fix released is no kev fix, on both sides
        _edit(run_dir, "vulns.json", lambda v: [r.update(kev=True) for r in v["vulns"] if r.get("status") == report_vulns.NOFIX])
    if kind in ("kb_nokev", "kb_nokev_empty", "kb_nokev_novulns"):   # NEXT 354 M2: the KB is loaded but holds no CISA KEV list
        _edit(run_dir, "vulns.json", lambda v: v["knowledge_base"].update(kev=None))
    if kind == "kb_nokev_empty":               # NEXT 366: no KEV row at all, so the figure is 0 -> "not checked", never 0
        _edit(run_dir, "vulns.json", lambda v: [r.update(kev=False) for r in v["vulns"]])
    if kind == "kb_nokev_novulns":      # S-c: a KB beside a vulns step that did not run: the plan's own "not run" case, no KEV words
        _edit(run_dir, "run.json", _stage("skipped", "vulns"))
    if kind in ("web_kev", "web_kev_row", "web_kev_all", "web_kev_possible", "web_kev_banner", "web_kev_banner_other", "web_kev_banner_ruled", "web_kev_banner_offinv"):               # NEXT 354: a web-template-kev finding (two devices, one carried) is the same item on both sides
        def web_kev(fdata):
            from scanengine import webkev
            inv = json.loads((run_dir / "inventory.json").read_text())
            ips = [d["ips"][0] for d in inv[:2]]
            cve = "CVE-2099-0001"
            lines = [{"template-id": "t", "ip": ip, "port": "80", "info": {"severity": "high", "classification": {"cve-id": [cve]}},
                      **({"carried_from": "20261101_010000"} if n else {})} for n, ip in enumerate(ips)]
            lines.append({"template-id": "t2", "ip": ips[1], "port": "81",
                          "info": {"severity": "high", "classification": {"cve-id": ["CVE-2099-0003"]}}})
            (run_dir / "nuclei.jsonl").write_text("\n".join(json.dumps(x) for x in lines))
            kb = {"kev": "2026-11-10", "web_kev": {cve: {"kev": True, "cvss": 9.8}, "CVE-2099-0003": {"kev": True, "cvss": None}}}
            fl, _ = webkev.apply(fdata["findings"] if isinstance(fdata, dict) else fdata, inv, run_dir, kb)
            assert [len(f["devices"]) for f in fl[-2:]] == [2, 1], fl[-2:]
            if isinstance(fdata, dict):
                fdata["findings"] = fl
        _edit(run_dir, "findings.json", web_kev)
        if kind in ("web_kev_banner", "web_kev_banner_other", "web_kev_banner_ruled", "web_kev_banner_offinv"):    # MF2: the banner-only KEV row + its vuln-kev-banner finding on the web finding's device 0 are the same problem
            ip0 = json.loads((run_dir / "inventory.json").read_text())[0]["id"]     # NEXT 379 other: a banner row for another CVE
            brow = {"device": ip0, "port": 80, "cve": "CVE-2099-0005" if kind == "web_kev_banner_other" else "CVE-2099-0001", "cvss": 9.8, "kev": True, "confidence": "banner",
                    "status": "possible, version banner only", "source": "banner", "epss": 0.1, "nuclei_hint": False, "cvss_version": "3.1"}
            if kind == "web_kev_banner_offinv":   # 379 review SHOULD-2: a banner row + finding on an address no device owns
                ip0 = brow["device"] = "198.51.100.77"
            _edit(run_dir, "vulns.json", lambda v: v["vulns"].append(brow))
            if kind == "web_kev_banner_ruled":    # 379 review SHOULD-1: a ruled-out banner kev row is no banner-only CVE (tierOf)
                _edit(run_dir, "vulns.json", lambda v: v["vulns"].append({**brow, "cve": "CVE-2099-0005", "status": "fixed by distro backport"}))
            def banner(fd):
                nxt = next(f for f in fd["findings"] if f["rule"] == "vuln-kev-banner")
                nxt["devices"] = [{"id": ip0, "name": ip0}]
            _edit(run_dir, "findings.json", banner)
        if kind not in ("web_kev", "web_kev_banner", "web_kev_banner_other", "web_kev_banner_ruled", "web_kev_banner_offinv"):           # S1: a known-exploited row for CVE-2099-0001 on device 0 (all: on both): the web item skips it
            devs = [d["id"] for d in json.loads((run_dir / "inventory.json").read_text())[:2]]
            devs = devs if kind == "web_kev_all" else devs[:1]
            row = {"port": 80, "cve": "CVE-2099-0001", "cvss": 9.8, "kev": True, "confidence": "distro",
                   "status": "vulnerable", "source": "oval", "epss": 0.1, "nuclei_hint": False, "cvss_version": "3.1"}
            if kind == "web_kev_possible":   # a possible (banner-only) row is no plan item, so it covers nothing
                row |= {"confidence": "banner", "status": "possible, version banner only"}
            _edit(run_dir, "vulns.json", lambda v: v["vulns"].extend({**row, "device": d} for d in devs))
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    snap = snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(), sites_root=tmp_path / "sites")
    if lan:
        from app.feedview import lan_view
        snap = lan_view(snap)
    js = _node_plan(tmp_path, snap)
    py = _py_plan(run_dir)
    if kind == "full":
        assert len(js["items"]) >= 3 and any(i["kind"] == "vuln" for i in js["items"]), js   # the fixture exercises both kinds
        # NEXT 325 (review 5ef64058 NIT-7): the fixture's no-fix row (ui_fixture.VULNS) reaches the plan's text on both sides
        assert any(report_plan.NOFIX_WATCH in i["text"] for i in js["items"]), [i["text"] for i in js["items"]]
    if kind == "web_kev_all":           # every web device of the CVE is covered: the item is gone on both sides; CVE-3 stays
        assert not any(i["key"] == "f:web-template-kev:CVE-2099-0001" for i in js["items"]), js
        assert any(i["key"] == "f:web-template-kev:CVE-2099-0003" for i in js["items"]), js
    if kind == "web_kev_banner":        # MF2: one kev item for that device, the banner finding is dropped; both devices stay on the web item
        assert not any(i["key"] == "f:vuln-kev-banner" for i in js["items"]), js
        assert len(next(i for i in js["items"] if i["key"] == "f:web-template-kev:CVE-2099-0001")["devs"]) == 2, js
    if kind == "web_kev_banner_ruled":  # the ruled-out CVE-5 row is no flaw left: web CVE-1 covers the banner finding
        assert not any(i["key"] == "f:vuln-kev-banner" for i in js["items"]), js
    if kind == "web_kev_banner_offinv":
        assert any(i["key"] == "f:vuln-kev-banner" for i in js["items"]), js
    if kind == "web_kev_banner_other":  # NEXT 379: banner CVE-5 + web CVE-1 on one device are two flaws: the banner item stays
        assert any(i["key"] == "f:vuln-kev-banner" for i in js["items"]), js
    if kind == "web_kev_possible":
        assert len(next(i for i in js["items"] if i["key"] == "f:web-template-kev:CVE-2099-0001")["devs"]) == 2, js
    if kind == "web_kev_row":
        one = next(i for i in js["items"] if i["key"] == "f:web-template-kev:CVE-2099-0001")
        assert len(one["devs"]) == 1, js                      # S1: 2 devices, one covered by its kev row
    if kind == "web_kev":               # plan.js already keys kev on the rule name: no JS change, pinned here
        item = next(i for i in js["items"] if i["key"] == "f:web-template-kev:CVE-2099-0001")
        assert item["kev"] is True and item["sure"] is True and len(item["devs"]) == 2, js
        two = next(i for i in js["items"] if i["key"] == "f:web-template-kev:CVE-2099-0003")     # M1: a second CVE is its own item
        assert two["kev"] is True and len(two["devs"]) == 1 and "CVE-2099-0003" in two["title"], js
    if kind == "fragile_row":
        assert "v:the affected software" in [i["key"] for i in js["items"]] and "v:http" not in [i["key"] for i in js["items"]]
    if kind == "versions_failed":
        assert not any(k.startswith("v:OpenSSH") for k in (i["key"] for i in js["items"])), js
    if kind == "vulns_stopped":
        assert js["items"] and not any(i["kind"] == "vuln" for i in js["items"]), js
    if kind == "vulns_partial":
        assert any(i["kind"] == "vuln" for i in js["items"]), js
    if kind == "wide":
        names = {n for i in js["items"] for n in i["names"]}
        assert "192.0.2.20" in names and "192.0.2.110" in names, names       # localhost.* and 41 letters: the address
        assert any(i["key"] == "f:A finding with no rule" for i in js["items"])
        ssh = next(i for i in js["items"] if any("CVE-2026-3007" == c for c in i["cves"]))
        assert ssh["key"] == "v:OpenSSH" and ssh["level"] == "critical" and ssh["sure"] is False, ssh   # not confirmed at its worst
        old = next(i for i in js["items"] if i["key"] == "v:OpenSSH 7.4")
        assert old["level"] == "critical" and old["sure"] is True, old
        # plan.js keys a fix by its product, so one key never holds two products: its "and N more" title cannot occur
        assert len(js["items"]) > report_plan.REACH_CAP and len(js["steps"]) == report_plan.REACH_CAP, js
        assert js["info"] == ["f:ntp-mode6"] and any(i["level"] == "unknown" for i in js["items"]), js
        keys = [i["key"] for i in js["items"]]
        assert keys.index("f:rdp-nla-off") < keys.index("v:the affected software"), keys   # confirmed before not, at one level
        assert any(i["key"] == "v:Service on port 8081" for i in js["items"]) and any(i["key"] == "v:the affected software" for i in js["items"]), js # NEXT 397: the port, never the service guess
    got = [{"key": it.key, "kind": it.kind, "level": it.level, "kev": it.kev, "sure": it.sure, "title": it.title, "text": it.text,
            "devs": list(it.devs), "names": list(it.devs.values()), "cves": list(it.cves), "nofix": it.nofix} for it in py.items]
    assert got == js["items"]
    assert [it.key for it in py.info] == js["info"]
    reach = py.reach()
    assert reach["steps"] == js["steps"] and reach["all"] == js["all"]
    # S1 (967cf806 review): the same plan through the report's real path, build_context -> report_main.plan_of, so the rows
    # and the vulnerability context the report hands plan_inputs are the ones it prints from, not a copy made for this test
    fdata = json.loads((run_dir / "findings.json").read_text())
    if any(f.get("severity") not in SEVERITIES for f in fdata.get("findings") or []):
        # a level the engine never writes (the console's robustness fixtures): the report refuses the run, naming it, as for
        # any hand-edited folder (build_context), rather than print a plan; the console's plan above still agrees
        with pytest.raises(report.ReportError, match="malformed record"):
            report.build_context(run_dir, _site, NOW)
        return
    plan = report.build_context(run_dir, _site, NOW)["plan"]
    main = [{"key": i["key"], "kind": i["kind"], "level": i["level"], "kev": i["kev"], "sure": i["sure"], "title": i["title_raw"],
             "devs": i["device_ids"], "names": i["devices"], "cves": i["cves"]} for i in plan["items"]]
    assert main == [{k: v for k, v in {**i, "cves": len(i["cves"])}.items() if k not in ("text", "nofix")} for i in js["items"]]
    words = "Not checked: no CISA known-exploited list loaded"
    # NEXT 366: kb_nokev's fixture still carries a banner-only KEV CVE, so the figure is positive and shows ahead of
    # "not checked" (NEXT 379); kb_nokev_empty has no KEV row at all, which is the "not checked, never 0" case
    not_checked = kind == "kb_nokev_empty"
    assert plan["kev_unlisted"] is js["kevOff"] is not_checked            # S-c: a KB beside a vulns step that did not run is False
    assert (words in js["head"]) is not_checked and ((words.lower()[:1] + words[1:]) in js["why"]) is not_checked
    if not_checked:
        assert "<b>—</b>" in js["why"] and "fixes for known-exploited CVEs" in js["why"], js["why"]                 # NEXT 354 M2: one rule on both sides
    glance = next(g for g in report.build_context(run_dir, _site, NOW)["glance"] if g["key"] == "kev")
    if not_checked:
        assert glance["value"] is None and glance["word"] == "Not checked" and "no CISA known-exploited list loaded" in glance["means"]
        html = report.render_main(report.build_context(run_dir, _site, NOW))
        assert 'id="kev-not-checked"' in html and "Not checked: no CISA known-exploited list loaded." in html
    else:
        assert 'id="kev-not-checked"' not in report.render_main(report.build_context(run_dir, _site, NOW))
    if plan["kev"] is not None:
        assert plan["kev_fixes"] == js["kevN"] == report_plan.kev_fixes(py.items)
        # NEXT 366: the p1 figure is one KEV CVE per device on both twins (build_plan also counts the banner-only KEV CVEs
        # whose banner item was dropped, so a dropped banner CVE still counts once on its device)
        assert plan["kev"] == js["kevPairs"] == py.kev_pairs
        # NEXT 641a: kevN (kevFixes) + kevHeld now counts ONLY confirmed KEV, not possible (banner-only)
        assert js["kevN"] + js["kevHeld"] == sum(1 for i in js["items"] if i["kev"] and i["sure"])
        # NEXT 641a r5: the possible count (banner/likely KEV a fix clears) is one number on both twins
        assert js["kevPossible"] == report_plan.kev_possible(py.items), (kind, js["kevPossible"], py.items)
    if kind == "kev_nofix":
        held = [i for i in js["items"] if i["nofix"]]
        assert held and all(i["kev"] for i in held) and js["kevHeld"] >= len(held), js
    assert plan["count"] == len(js["items"]) and plan["reach"]["steps"] == js["steps"] and plan["reach"]["all"] == js["all"]
