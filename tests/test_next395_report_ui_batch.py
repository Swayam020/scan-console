"""Report/UI batch (pen approval 2 Dec, C3, display and report layer only; LIGHT-C3-2D): NEXT 395 (the gateway named from
what is known), 397 (no bare nmap service name as a label), 399 (the map tooltip stays on screen), 406 (a display-only brand,
"Camera or video recorder"), 408 (a network maker's device with every TCP port closed), 411 (Appendix J names the
unversioned services). None of them changes a role, a vendor or a fragile mark: the last test pins that. RFC 5737 only."""
import json

import pytest
import ui_fixture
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
