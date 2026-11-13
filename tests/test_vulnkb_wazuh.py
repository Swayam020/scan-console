"""Optional Wazuh connector stub tests."""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

import scanengine.vulnkb.wazuh as wazuh
from scanengine.vulnkb.model import analyse_vulns, write_vulns_json
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import CpeMatch, CveRecord, VulnStore


def test_stub_raises_wazuh_not_configured():
    with pytest.raises(wazuh.WazuhNotConfiguredError) as info:
        wazuh.WazuhVulnSourceStub().fetch_agent_vulnerabilities(["001"])
    msg = str(info.value)
    assert "optional connector" in msg and "read-only indexer user" in msg
    assert "does not require it" in msg


def test_stub_module_has_no_http_or_indexer_client():
    tree = ast.parse(Path(wazuh.__file__).read_text())
    modules = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    modules |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not {m for m in modules if m.split(".")[0] in {"urllib", "http", "httpx", "requests",
                                                          "socket", "ssl", "opensearchpy"}}
    assert modules <= {"__future__", "typing", "scanengine.vulnkb.model"}
    text = Path(wazuh.__file__).read_text()
    assert "https://" not in text and "9200" not in text


def _run(tmp_path, monkeypatch):
    def never(*_a, **_k):
        raise AssertionError("analyse_vulns must not construct or call the Wazuh stub")

    monkeypatch.setattr(wazuh, "WazuhVulnSourceStub", never)
    store = VulnStore(tmp_path / "vulnkb.sqlite")
    store.initialize()
    store.upsert_cve(CveRecord("CVE-0000-0001", None, None, "s", 7.5, "3.1", None))
    store.replace_cpe_matches("CVE-0000-0001", [CpeMatch(
        "CVE-0000-0001", 0, 0, "OR", False, None, "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*", True)])
    svc = ObservedService(device="192.0.2.10", port=443, banner="Acme Widget 1.2.3", cpe=None,
                          cpes=("cpe:/a:acme:widget:1.2.3",), version="1.2.3")
    findings = analyse_vulns([svc], store)
    store.close()
    return findings


def test_analyse_vulns_does_not_call_wazuh_stub(tmp_path, monkeypatch):
    findings = _run(tmp_path, monkeypatch)
    assert [f.cve for f in findings] == ["CVE-0000-0001"]


def test_analyse_vulns_succeeds_without_any_siem(tmp_path, monkeypatch):
    findings = _run(tmp_path, monkeypatch)
    out = tmp_path / "vulns.json"
    write_vulns_json(findings, out)
    [obj] = json.loads(out.read_text())
    assert obj["confidence"] == "banner" and obj["source"] == "nvd"
    assert all(f.confidence != "authenticated" for f in findings)
