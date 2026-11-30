"""hvcheck round 4 (UNKNOWN-ENV-30N; the pen's rulings on briefs/hvcheck-unknown-env.md, 30 Nov):

A2: a device whose only hypervisor signature is hypervisor-esxi-slp (427 + 443) is never read: SLP also runs on printers,
    NAS boxes and other gear, and on a routed network no maker rule (they need a MAC) takes such a printer first. It stays
    fragile, recorded kept with why "slp-only" ("not read: SLP alone also fits printers"). Both the guard's plan and the
    pipeline's readable set leave it out. 427 + 443 together with 902 or 5480 is still read.
A6: "envoy" (VMWARE_EXTRA_MARKERS, was VCENTER_MARKERS; VMware-wide: ESXi 8 fronts with envoy too) is a marker on every VMware-kind read, so such a
    device is kept, never cleared. A Proxmox read is unchanged.
Fixtures from several vendors and versions: ESXi 6.5 / 7.0 U3 / 8.0 U2 and vCenter about bodies, Proxmox VE 7.x and 8.x
pages, VMware Workstation's "ws" product line (confirmed, so it stays fragile, and never an ESXi row), Apache, IIS,
lighttpd, iDRAC, iLO and a NAS page on 443 (cleared only with no marker), routed (no MAC) classification.
All answers are hand-written; builds are made up (99000xxx); RFC 5737 addresses. Fakes only: no socket opens."""
import json
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine import autofragile, hvread, hvwords, rules
from scanengine.grammar import Ctx
from scanengine.guard import Guard, HvDevice
from scanengine.hvread import Answer, judge
from scanengine.rules import load_layers
from test_autofragile import CONFIG_RULES, OUI, write_run
import test_hvcheck_step3_handoff as s3

ESXI_SIGS = ("hypervisor-esxi-auth",)
SLP_SIGS = ("hypervisor-esxi-slp",)
VC_SIGS = ("hypervisor-vcenter",)
PVE_SIGS = ("hypervisor-proxmox",)
CA_CERT = b"0\x82\x01\x00 CN=esx01.corp.example.test O=Example Corp CA"      # a CA-signed name, no product in it
VM_CERT = b"0\x82\x01\x00 CN=localhost.localdomain O=VMware Installer"
PRINTER, ROUTED_ESXI, SLP_ESXI, SLP_VC = "192.0.2.50", "192.0.2.51", "192.0.2.52", "192.0.2.53"


def ans(status=200, body=b"", ctype="text/html", headers=(), cert=CA_CERT, reason="OK"):
    hs = ([("Content-Type", ctype)] if ctype else []) + list(headers)
    return Answer(error=None, version=11, status=status, reason=reason, headers=tuple(hs), body=body, cert_der=cert,
                  bytes_read=len(body) + 100, writes=1)


def about(name, full, version, build, line, api="HostAgent", api_version="8.0.2.0", patch=None, os_type="vmnix-x86"):
    extra = f"<patchLevel>{patch}</patchLevel>" if patch else ""
    return ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
            ' xmlns="urn:vim25"><soapenv:Body><RetrieveServiceContentResponse><returnval><about>'
            f"<name>{name}</name><fullName>{full}</fullName><vendor>VMware, Inc.</vendor><version>{version}</version>"
            f"<build>{build}</build><osType>{os_type}</osType><productLineId>{line}</productLineId>"
            f"<apiType>{api}</apiType><apiVersion>{api_version}</apiVersion>{extra}</about></returnval>"
            "</RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>").encode()


# --- A2: SLP alone is never read ------------------------------------------------------------------------------------------

def routed_run(tmp_path, ports):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    write_run(run, [{"ip": ip, "family": "unix-like"} for ip in ports], ports)      # no MAC: a routed network
    return run


ROUTED = {PRINTER: [427, 443, 80], ROUTED_ESXI: [902, 443], SLP_ESXI: [427, 902, 443], SLP_VC: [427, 443, 5480]}


def test_a_routed_printer_with_slp_and_https_matches_only_the_slp_signature(tmp_path):
    """The precondition: on a routed network nothing else claims it, so before round 4 it was a read candidate."""
    found = autofragile.classify(routed_run(tmp_path, ROUTED), OUI, make_scope(["192.0.2.0/24"]),
                                 load_layers(CONFIG_RULES, None), extra_only=())
    assert autofragile.recorded_signatures(found[PRINTER]) == SLP_SIGS
    assert autofragile.recorded_signatures(found[ROUTED_ESXI]) == ESXI_SIGS


def test_the_guard_never_plans_an_slp_only_device(tmp_path):
    run = routed_run(tmp_path, ROUTED)
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
              hv_sources=s3.sources(tmp_path))
    g.hold_handoff()
    planned = {ip for d in g.hv_plan() for ip in d.ips}
    assert PRINTER not in planned
    assert {ROUTED_ESXI, SLP_ESXI, SLP_VC} <= planned           # 427 + 443 beside 902 or 5480 is still read


def slp_dev(ip):
    return HvDevice(ips=(ip,), signatures=SLP_SIGS, reads=((ip, 443, "vmware"),))


SLP_HOSTS = [*s3.HOSTS, {"ip": PRINTER, "family": "unix-like"}]
SLP_PORTS = {**s3.PORTS, PRINTER: [427, 443, 80]}


def hand_off(tmp_path, g):
    run = g.run_dir
    s3.write_run(run, SLP_HOSTS, SLP_PORTS)
    from dataclasses import replace
    from helpers import make_ctx
    from scanengine import pipeline
    from scanengine.run import RunState, StageState
    ctx = replace(make_ctx(run, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=s3.ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(), "versions": StageState()})
    stage = state.stages["ports"]
    stage.state = "done"
    blocked = pipeline._hand_off(state, ctx, OUI, stage)
    return state, ctx, blocked


def test_the_pipeline_never_reads_an_slp_only_device_even_when_a_plan_holds_it(tmp_path):
    """Defence in depth: a guard whose plan still named it gets no read for it; it stays fragile, kept slp-only."""
    g = s3.HvGuard(s3.runs(tmp_path), plan=[*s3.PLAN, slp_dev(PRINTER)])
    state, ctx, blocked = hand_off(tmp_path, g)
    assert blocked is None
    assert not [e for e in g.events if isinstance(e, tuple) and e[1] == PRINTER]
    assert PRINTER in state.auto_fragile
    rec = state.hypervisor[PRINTER]
    assert rec == {"verdict": "kept", "kinds": ["vmware"], "why": "slp-only", "device": [PRINTER]}
    assert PRINTER in g.excluded                                 # the plan is asked to leave it out too
    assert state.hypervisor[s3.ESXI]["verdict"] == "cleared"     # the others are still read


def test_with_the_read_off_an_slp_only_device_still_says_slp_only(tmp_path):
    g = s3.HvGuard(s3.runs(tmp_path), plan=s3.PLAN)
    g.hv_on = False
    state, ctx, blocked = hand_off(tmp_path, g)
    assert state.hypervisor[PRINTER]["why"] == "slp-only"
    assert state.hypervisor[s3.ESXI]["why"] == "check-off"
    assert not [e for e in g.events if isinstance(e, tuple)]


def test_slp_only_is_on_disk_in_run_json(tmp_path):
    g = s3.HvGuard(s3.runs(tmp_path), plan=s3.PLAN)
    state, ctx, blocked = hand_off(tmp_path, g)
    assert json.loads((ctx.run_dir / "run.json").read_text())["hypervisor"][PRINTER]["why"] == "slp-only"


def test_slp_only_reads_as_not_read_because_printers_also_use_slp():
    hv = {"verdict": "kept", "kinds": ["vmware"], "why": "slp-only", "device": [PRINTER]}
    assert hvwords._was_read(hv) == "never"
    line = hvwords.device_line(hv, [427, 443, 80], {}, None, [PRINTER])
    assert "SLP alone also fits printers" in line and "left alone to be safe" in line


# --- A6: envoy is a VMware marker on every VMware read --------------------------------------------------------------------

ENVOY_404 = ans(status=404, body=b"", ctype=None, headers=[("Server", "envoy")], reason="Not Found")


@pytest.mark.parametrize("sigs", [ESXI_SIGS, VC_SIGS, ("hypervisor-esxi-auth", "hypervisor-esxi-slp")])
def test_a_ca_cert_and_an_envoy_404_is_kept_on_every_vmware_signature(sigs):
    v = judge("vmware", ENVOY_404, sigs)
    assert v.verdict == "kept" and v.why == "marker" and v.evidence["marker"] == "envoy"


def test_an_envoy_page_on_esxi_with_a_body_is_kept_too():
    a = ans(status=200, body=b"<html><body>ok</body></html>", headers=[("Server", "envoy")])
    assert judge("vmware", a, ESXI_SIGS).verdict == "kept"


def test_a_proxmox_read_does_not_take_the_vmware_markers():
    a = ans(status=404, body=b"<html>404</html>", headers=[("Server", "envoy")], reason="Not Found")
    assert judge("proxmox", a, PVE_SIGS).verdict == "cleared"


# --- non-hypervisors on 443: cleared only with no marker ------------------------------------------------------------------

OTHERS = {
    "apache": ans(status=404, body=b"<!DOCTYPE HTML PUBLIC><html><head><title>404 Not Found</title></head><body><h1>Not Found"
                                   b"</h1><p>The requested URL was not found on this server.</p></body></html>",
                  headers=[("Server", "Apache/2.4.99 (Unix)")], reason="Not Found"),
    "iis": ans(status=404, body=b"<!DOCTYPE html><html><head><title>404 - File or directory not found.</title></head>"
                                b"<body><h2>404 - File or directory not found.</h2></body></html>",
               headers=[("Server", "Microsoft-IIS/10.0"), ("X-Powered-By", "ASP.NET")], reason="Not Found"),
    "lighttpd": ans(status=404, body=b"<?xml version=\"1.0\"?><html><head><title>404 Not Found</title></head><body>"
                                     b"<h1>404 Not Found</h1></body></html>", ctype="text/html",
                    headers=[("Server", "lighttpd/1.4.99")], reason="Not Found"),
    "idrac": ans(status=200, body=b"<html><head><title>iDRAC9 Login</title></head><body>Integrated Dell Remote Access "
                                  b"Controller</body></html>", headers=[("Server", "Apache")]),
    "ilo": ans(status=200, body=b"<html><head><title>iLO 6 Login</title></head><body>HPE Integrated Lights-Out</body></html>",
               headers=[("Server", "HPE-iLO-Server/1.30")]),
    "nas": ans(status=200, body=b"<html><head><title>Synology DiskStation</title></head><body>DSM</body></html>",
               headers=[("Server", "nginx")]),
    "printer": ans(status=200, body=b"<html><head><title>Printer Web Server</title></head><body>Status</body></html>",
                   headers=[("Server", "HTTP Server")]),
}


@pytest.mark.parametrize("name", sorted(OTHERS))
def test_a_non_hypervisor_page_with_no_marker_clears(name):
    assert judge("vmware", OTHERS[name], ESXI_SIGS).verdict == "cleared"


@pytest.mark.parametrize("name", sorted(OTHERS))
def test_the_same_page_with_a_vmware_certificate_is_kept(name):
    from dataclasses import replace
    v = judge("vmware", replace(OTHERS[name], cert_der=VM_CERT), ESXI_SIGS)
    assert v.verdict == "kept" and v.why == "marker"


@pytest.mark.parametrize("name", sorted(OTHERS))
def test_the_same_page_behind_envoy_is_kept(name):
    from dataclasses import replace
    a = OTHERS[name]
    v = judge("vmware", replace(a, headers=tuple(h for h in a.headers if h[0] != "Server") + (("Server", "envoy"),)),
              ESXI_SIGS)
    assert v.verdict == "kept"


# --- several versions confirm ----------------------------------------------------------------------------------------------

ABOUTS = {
    "esxi-6.5": (about("VMware ESXi", "VMware ESXi 6.5.0 build-99000065", "6.5.0", "99000065", "embeddedEsx",
                       api_version="6.5", patch=None), "6.5.0", "embeddedEsx"),
    "esxi-7.0u3": (about("VMware ESXi", "VMware ESXi 7.0.3 build-99000073", "7.0.3", "99000073", "embeddedEsx",
                         api_version="7.0.3.0", patch="3"), "7.0.3", "embeddedEsx"),
    "esxi-8.0u2": (about("VMware ESXi", "VMware ESXi 8.0.2 build-99000082", "8.0.2", "99000082", "embeddedEsx",
                         api_version="8.0.2.0", patch="2"), "8.0.2", "embeddedEsx"),
    "vcenter-8.0": (about("VMware vCenter Server", "VMware vCenter Server 8.0.2 build-99000802", "8.0.2", "99000802",
                          "vpx", api="VirtualCenter", os_type="linux-x64"), "8.0.2", "vpx"),
}


@pytest.mark.parametrize("name", sorted(ABOUTS))
def test_several_vmware_versions_confirm_with_their_own_version(name):
    body, version, line = ABOUTS[name]
    v = judge("vmware", ans(body=body, ctype="text/xml"), ESXI_SIGS if line != "vpx" else VC_SIGS)
    assert v.verdict == "confirmed" and v.product["version"] == version and v.product["product_line"] == line


@pytest.mark.parametrize("name", ["esxi-6.5", "esxi-7.0u3", "esxi-8.0u2"])
def test_an_esxi_about_is_an_esxi_host_and_vcenter_is_not(name):
    v = judge("vmware", ans(body=ABOUTS[name][0], ctype="text/xml"), ESXI_SIGS)
    assert rules.is_esxi({"hypervisor": {"verdict": v.verdict, "product": v.product}})
    vc = judge("vmware", ans(body=ABOUTS["vcenter-8.0"][0], ctype="text/xml"), VC_SIGS)
    assert not rules.is_esxi({"hypervisor": {"verdict": vc.verdict, "product": vc.product}})


def test_a_workstation_host_confirms_so_it_stays_fragile_and_is_never_an_esxi_host():
    body = about("VMware Workstation", "VMware Workstation 17.9.9 build-99000179", "17.9.9", "99000179", "ws",
                 os_type="win32-x86")
    v = judge("vmware", ans(body=body, ctype="text/xml"), ESXI_SIGS)
    assert v.verdict != "cleared" and v.verdict == "confirmed"
    assert not rules.is_esxi({"hypervisor": {"verdict": v.verdict, "product": v.product}})


@pytest.mark.parametrize("ver", ["7.4-3", "8.2.4", "8.3.0"])
def test_several_proxmox_versions_confirm(ver):
    page = (b"<!DOCTYPE html><html><head><title>pve - Proxmox Virtual Environment</title>"
            b'<script type="text/javascript" src="/pve2/js/pvemanagerlib.js?ver=' + ver.encode() + b'"></script></head></html>')
    v = judge("proxmox", ans(body=page), PVE_SIGS)
    assert v.verdict == "confirmed" and v.product["version"] == ver.split("-")[0]
