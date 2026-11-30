"""HYPERVISOR-CHECK-30N step 2a (plan v4 §2/§3/§10; Swayam "Yes, all 4", 30 Nov): the request and the verdict rules.

`scanengine/hvread.py` is pure: it builds the one request and judges an answer the guard's wire read returns. It never opens
a connection (a static test pins that it imports no socket, ssl, http.client or urllib, and that nothing but the guard imports
the wire module). Verdicts: `confirmed` (the product's own answer), `cleared` (§3's clear negative, every rule holding), `kept`
(anything else: it stays fragile). Every fixture is hand-written from Broadcom's AboutInfo field list and the pve template; the
addresses are documentation ones; no answer seen in any scan is used."""
import ast
import hashlib
from pathlib import Path

import pytest

from scanengine import hvread
from scanengine.hvread import Answer, combine, judge, request_bytes

ROOT = Path(__file__).resolve().parents[1]
IP = "192.0.2.10"
ESXI_SIGS = ("hypervisor-esxi-auth",)
VC_SIGS = ("hypervisor-vcenter",)
PVE_SIGS = ("hypervisor-proxmox",)
CERT = b"0\x82\x01\x00 CN=login.example.test O=Example Org"          # a DER stand-in: the name strings are ASCII
VM_CERT = b"0\x82\x01\x00 CN=localhost.localdomain O=VMware Installer"


def about(api="HostAgent", line="embeddedEsx", vendor="VMware, Inc.", full="VMware ESXi 8.0.2 build-22380479",
          name="VMware ESXi", version="8.0.2", build="22380479", patch=None):
    extra = f"<patchLevel>{patch}</patchLevel>" if patch else ""
    return ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
            ' xmlns="urn:vim25"><soapenv:Body><RetrieveServiceContentResponse><returnval><about>'
            f"<name>{name}</name><fullName>{full}</fullName><vendor>{vendor}</vendor><version>{version}</version>"
            f"<build>{build}</build><osType>vmnix-x86</osType><productLineId>{line}</productLineId>"
            f"<apiType>{api}</apiType><apiVersion>8.0.2.0</apiVersion>{extra}</about></returnval>"
            "</RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>").encode()


def ans(status=200, body=b"", ctype="text/html", headers=(), cert=CERT, error=None, version=11, reason="OK", **kw):
    hs = ([("Content-Type", ctype)] if ctype else []) + list(headers)
    return Answer(error=error, version=version, status=status, reason=reason, headers=tuple(hs), body=body,
                  cert_der=cert, bytes_read=len(body) + 100, **kw)


PVE_PAGE = (b'<!DOCTYPE html><html><head><title>pve1 - Proxmox Virtual Environment</title>'
            b'<script type="text/javascript" src="/pve2/js/pvemanagerlib.js?ver=8.1.4-1700000000"></script></head></html>')
PVE_NOVER = b'<html><head><script src="/pve2/js/pvemanagerlib.js"></script></head></html>'
NGINX_404 = b"<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center></body></html>"


# --- the request ----------------------------------------------------------------------------------------------------
def test_the_sdk_body_is_vmware_version_nse_byte_for_byte():
    # nmap 7.99x scripts/vmware-version.nse:39 (the one-line `req=`), the request -sV already sends to every web port
    assert hashlib.sha256(hvread.SDK_BODY).hexdigest() == "02488a4a4e59742914e4bb691e441d7b862198fa4801dabac8c7c074e0766986"
    assert len(hvread.SDK_BODY) == 441
    nse = Path("/usr/share/nmap/scripts/vmware-version.nse")
    if nse.exists():
        line = next(l for l in nse.read_text().splitlines() if l.strip().startswith("req='"))
        assert line.strip()[5:-1].encode() == hvread.SDK_BODY


def test_the_vmware_request_is_nmaps_header_set_with_our_user_agent():
    r = request_bytes("vmware", IP, 443)
    head, body = r.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    assert lines[0] == b"POST /sdk HTTP/1.1"
    assert sorted(l.split(b":", 1)[0] for l in lines[1:]) == [b"Connection", b"Content-Length", b"Host", b"User-Agent"]
    assert f"Host: {IP}".encode() in lines and b"Connection: close" in lines
    assert f"Content-Length: {len(hvread.SDK_BODY)}".encode() in lines
    assert b"User-Agent: SecureWatchScan-hvread/1" in lines
    assert body == hvread.SDK_BODY
    assert b"Content-Type" not in head and b"SOAPAction" not in head


def test_the_proxmox_request_is_one_get_of_the_root_page():
    r = request_bytes("proxmox", IP, 8006)
    assert r == (f"GET / HTTP/1.1\r\nHost: {IP}:8006\r\nConnection: close\r\nUser-Agent: SecureWatchScan-hvread/1\r\n\r\n"
                 ).encode()


@pytest.mark.parametrize("kind, ip, port", [("vmware", IP, 8006), ("proxmox", IP, 443), ("ssh", IP, 22),
                                            ("vmware", "host.example", 443), ("vmware", "192.0.2.010", 443),
                                            ("vmware", "2001:db8::1", 443)])
def test_no_other_request_can_be_built(kind, ip, port):
    with pytest.raises(ValueError):
        request_bytes(kind, ip, port)


def test_the_signature_table_matches_the_built_in_rules():
    from scanengine.rules import load
    ids = {s.id for s in load(ROOT / "config" / "rules.yml").fragile if s.id.startswith("hypervisor-")}
    assert ids == set(hvread.HYPERVISOR_SIGNATURES)
    assert hvread.HYPERVISOR_SIGNATURES == {"hypervisor-esxi-auth": "vmware", "hypervisor-esxi-slp": "vmware",
                                            "hypervisor-vcenter": "vmware", "hypervisor-proxmox": "proxmox"}
    assert hvread.KIND_PORT == {"vmware": 443, "proxmox": 8006}


# --- the module never opens a connection ---------------------------------------------------------------------------
NET = {"socket", "ssl", "http", "urllib", "asyncio", "selectors", "requests", "httpx", "urllib3", "subprocess"}


def _imports(path):
    """Every module a file imports (the root and the full dotted name), plus each attribute named hvwire and each string
    argument of a call that names it (importlib.import_module, __import__, getattr): the ways in that a plain import
    scan misses (review 7d987276 S3 b). Comments and docstrings are not code and are never read."""
    tree = ast.parse(path.read_text())
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name.split(".")[0] for a in node.names} | {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            out.add((node.module or "").split(".")[0])
            out.add(node.module or "")
            out |= {f"{node.module}.{a.name}" for a in node.names}
        elif isinstance(node, ast.Attribute) and node.attr == "hvwire":
            out.add(f"attribute .{node.attr}")
        elif isinstance(node, ast.Call):
            out |= {f"string {a.value}" for a in [*node.args, *(k.value for k in node.keywords)]
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and "hvwire" in a.value}
    return out


def test_hvread_imports_no_network_module():
    assert not (_imports(ROOT / "scanengine" / "hvread.py") & NET)
    assert not any("hvwire" in m for m in _imports(ROOT / "scanengine" / "hvread.py"))


def test_only_the_guard_imports_the_wire_module():
    users = sorted(str(p.relative_to(ROOT)) for d in ("scanengine", "app") for p in (ROOT / d).rglob("*.py")
                   if p.name != "hvwire.py" and any("hvwire" in m for m in _imports(p)))
    assert users == ["scanengine/guard.py"]


# --- confirmed ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body, product", [
    (about(version="6.7.0", build="14320388", full="VMware ESXi 6.7.0 build-14320388"), ("VMware ESXi 6.7.0 build-14320388", "6.7.0", "14320388")),
    (about(version="7.0.3", build="21930508", full="VMware ESXi 7.0.3 build-21930508", patch="7.0.3"), ("VMware ESXi 7.0.3 build-21930508", "7.0.3", "21930508")),
    (about(), ("VMware ESXi 8.0.2 build-22380479", "8.0.2", "22380479")),
    (about(api="VirtualCenter", line="vpx", name="VMware vCenter Server", full="VMware vCenter Server 8.0.2 build-22617221",
           build="22617221"), ("VMware vCenter Server 8.0.2 build-22617221", "8.0.2", "22617221")),
    (about(vendor="Broadcom Inc."), ("VMware ESXi 8.0.2 build-22380479", "8.0.2", "22380479")),     # Broadcom era
    (about(line="ws", name="VMware Workstation", full="VMware Workstation 17.5.0 build-22583795", version="17.5.0",
           build="22583795"), ("VMware Workstation 17.5.0 build-22583795", "17.5.0", "22583795")),
], ids=["esxi67", "esxi70-patch", "esxi80", "vcenter", "broadcom-vendor", "workstation"])
def test_a_vmware_about_confirms(body, product):
    v = judge("vmware", ans(body=body, ctype="text/xml; charset=utf-8"), ESXI_SIGS)
    assert v.verdict == "confirmed", v
    assert (v.product["full_name"], v.product["version"], v.product["build"]) == product


def test_an_about_with_no_product_line_is_a_marker_not_a_confirm():
    v = judge("vmware", ans(body=about(line=""), ctype="text/xml"), ESXI_SIGS)
    assert (v.verdict, v.why) == ("kept", "marker")


def test_an_about_with_another_api_type_is_kept():
    v = judge("vmware", ans(body=about(api="Other"), ctype="text/xml"), ESXI_SIGS)
    assert (v.verdict, v.why) == ("kept", "marker")


@pytest.mark.parametrize("page, version", [(PVE_PAGE, "8.1.4"), (PVE_NOVER, None),
                                           (PVE_PAGE.replace(b"?ver=8.1.4-1700000000", b"?ver="), None)])
def test_a_proxmox_page_confirms(page, version):
    """The pvemanagerlib.js script tag confirms (plan §3); the version is shown only when ver= carries one (§6)."""
    v = judge("proxmox", ans(body=page), PVE_SIGS)
    assert v.verdict == "confirmed" and v.product == {"name": "Proxmox VE", "version": version}, v


def test_a_proxmox_word_without_the_script_tag_is_a_marker():
    v = judge("proxmox", ans(body=b"<html><title>Proxmox Backup</title></html>"), PVE_SIGS)
    assert (v.verdict, v.why) == ("kept", "marker"), v


# --- cleared: §3, every rule ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("a", [
    ans(status=404, body=NGINX_404, headers=[("Server", "nginx")]),
    ans(status=200, body=b"<html><title>Example Router login</title></html>"),
    ans(status=401, body=b"", ctype=None, headers=[("WWW-Authenticate", 'Basic realm="login"')]),
    ans(status=301, body=b"", ctype=None, headers=[("Location", "/ui/login.html")]),
    ans(status=405, body=b'{"error":"method"}', ctype="application/json"),
    ans(status=200, body="café".encode("latin-1"), ctype="text/plain; charset=ISO-8859-1"),
], ids=["nginx-404", "other-login", "401", "301-not-followed", "405-json", "latin1-declared"])
def test_a_clear_negative_clears(a):
    v = judge("vmware", a, ESXI_SIGS)
    assert v.verdict == "cleared", v
    assert v.evidence["status"] == a.status


def test_the_cleared_evidence_is_status_server_and_cert_text():
    v = judge("vmware", ans(status=404, body=NGINX_404, headers=[("Server", "nginx")]), ESXI_SIGS)
    assert v.evidence == {"status": 404, "server": "nginx", "cert": "CN=login.example.test O=Example Org"}


# --- kept: the pen's five and every other case ---------------------------------------------------------------------
@pytest.mark.parametrize("a, why", [
    (ans(status=404, body=NGINX_404, headers=[("Server", "nginx")], cert=VM_CERT), "marker"),        # default VMware cert
    (ans(error="timeout"), "timeout"),
    (ans(error="refused"), "refused"),
    (ans(error="reset"), "reset"),
    (ans(error="tls"), "tls"),
    (ans(error="no_http"), "no_http"),                                                               # TLS-only
    (ans(error="garbage"), "garbage"),                                                               # invalid status line
    (ans(status=200, body=b"\x00\x01\x02\xff\xfe", ctype="application/octet-stream"), "garbage"),
    (ans(status=200, body=b"\xff\xfe\xfa not utf-8", ctype="text/html"), "garbage"),
    (ans(status=200, body=b"abc", ctype=None), "garbage"),                                           # undeclared non-empty
    (ans(status=503, body=b"busy", ctype="text/plain"), "status"),
    (ans(status=500, body=b"", ctype=None), "status"),
    (ans(status=400, body=b"bad request", ctype="text/plain"), "status"),                            # review v3 MUST
    (ans(status=302, version=9), "status"),
    (ans(error="incomplete"), "incomplete"),
    (ans(error="too_large"), "too_large"),
    (ans(error="stopped"), "stopped"),
    (ans(status=200, body=b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>', ctype="text/xml"), "marker_or_doctype"),
    (ans(status=200, body=b"<x/>", ctype="text/xml", headers=[("Server", "VMware-Hostd")]), "marker"),
    (ans(status=404, body=b"", ctype=None, cert=b""), "no_cert"),                                     # review v3 MUST
    (ans(status=404, body=b"", ctype=None, cert=None), "no_cert"),
    (ans(status=404, body=b"see vSphere docs", ctype="text/plain"), "marker"),
    (ans(status=404, body=b"", ctype=None, reason="Not Found (vim25)"), "marker"),
    (ans(status=404, body=b"", ctype=None, headers=[("X-Vmware-Thing", "1")]), "marker"),             # a header name
    (ans(status=404, body=b"PVE Cluster offline", ctype="text/plain"), "marker"),
], ids=["vmware-cert", "timeout", "refused", "reset", "tls", "tls-only", "bad-status-line", "binary", "undecodable",
        "undeclared", "503", "500", "400", "http09", "partial", "too-large", "stopped", "doctype", "vmware-header",
        "empty-cert", "no-cert", "marker-body", "marker-reason", "marker-header-name", "pve-cluster"])
def test_anything_else_is_kept(a, why):
    v = judge("vmware", a, ESXI_SIGS)
    assert v.verdict == "kept", v
    assert v.why == ("doctype" if why == "marker_or_doctype" else why), v        # review de5fe250 N3: pinned


@pytest.mark.parametrize("a", [ans(status=404, body=b"", ctype=None, headers=[("Server", "envoy")]),
                               ans(status=403, body=b"", ctype=None),
                               ans(status=404, body=b"", ctype="text/plain")])
def test_a_vcenter_signature_never_clears_on_a_bare_404_or_403(a):
    v = judge("vmware", a, VC_SIGS)
    assert (v.verdict, v.why) in {("kept", "vcenter_bare"), ("kept", "marker")}, v
    # round 4 A6: envoy is a marker on every VMware read; the bare-answer rule stays vcenter only
    assert judge("vmware", a, ESXI_SIGS).verdict == ("kept" if ("Server", "envoy") in a.headers else "cleared")


def test_envoy_is_a_marker_on_every_vmware_read_and_not_on_a_proxmox_one():
    """Round 4 A6 (the pen, 30 Nov): ESXi 8 fronts with envoy too, so it is VMware-wide; was vcenter only."""
    a = ans(status=200, body=b"<html>ok</html>", headers=[("Server", "envoy")])
    assert judge("vmware", a, VC_SIGS).verdict == "kept"
    assert judge("vmware", a, ESXI_SIGS).verdict == "kept"
    assert judge("proxmox", a, PVE_SIGS).verdict == "cleared"


# --- a device: every read --------------------------------------------------------------------------------------------
def _v(verdict):
    return hvread.Verdict(verdict=verdict, why="x", evidence={}, product={})


@pytest.mark.parametrize("vs, want", [(["cleared"], "cleared"), (["cleared", "cleared"], "cleared"),
                                       (["cleared", "kept"], "kept"), (["kept", "confirmed"], "confirmed"),
                                       (["cleared", "confirmed"], "confirmed"), ([], "kept")])
def test_a_device_clears_only_when_every_read_cleared(vs, want):
    assert combine([_v(x) for x in vs]) == want


def test_judge_never_raises_on_odd_input():
    for a in (ans(status=200, body=b"<about><apiType>HostAgent", ctype="text/xml"),       # truncated XML
              ans(status=200, body=about() * 3, ctype="text/xml"),
              Answer(error=None, version=11, status=200, reason="OK", headers=(), body=None, cert_der=CERT, bytes_read=0)):
        assert judge("vmware", a, ESXI_SIGS).verdict == "kept"


# --- review de5fe250 M2: a body the console cannot read as sent is garbage, never a negative ------------------------------
@pytest.mark.parametrize("hdrs", [[("Content-Encoding", "gzip")], [("Content-Encoding", "br")], [("Content-Encoding", "deflate")],
                                  [("Transfer-Encoding", "gzip, chunked")], [("Transfer-Encoding", "identity, chunked")],
                                  # review 9db41eb5 SHOULD-1: a second header of the same name counts too
                                  [("Content-Encoding", "identity"), ("Content-Encoding", "gzip")],
                                  [("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "gzip")],
                                  [("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "chunked")],
                                  [("Transfer-Encoding", "chunked ")], [("Transfer-Encoding", " chunked")]])  # 4dcda033: exact
def test_an_encoded_body_is_garbage(hdrs):
    import gzip
    body = gzip.compress(b"<html>VMware ESXi</html>")
    v = judge("vmware", ans(status=200, body=body, ctype="text/html; charset=iso-8859-1", headers=hdrs), ESXI_SIGS)
    assert (v.verdict, v.why) == ("kept", "garbage"), v


@pytest.mark.parametrize("hdr", [("Content-Encoding", "identity"), ("Transfer-Encoding", "chunked")])
def test_identity_and_plain_chunked_are_read_as_text(hdr):
    v = judge("vmware", ans(status=404, body=NGINX_404, headers=[("Server", "nginx"), hdr]), ESXI_SIGS)
    assert v.verdict == "cleared", v


# --- review de5fe250 N1: a UTF-16 (BMPString) certificate name is searched too -------------------------------------------
@pytest.mark.parametrize("pad", [b"", b"\x00"])
def test_a_utf16_certificate_marker_is_seen(pad):
    cert = b"0\x82\x01\x00" + pad + "O=VMware Installer".encode("utf-16-be")
    v = judge("vmware", ans(status=404, body=NGINX_404, headers=[("Server", "nginx")], cert=cert), ESXI_SIGS)
    assert (v.verdict, v.why) == ("kept", "marker"), v
