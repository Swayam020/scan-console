"""NEXT 396 (pen check of a 1 Dec office run): testssl.sh rated secure_client_renego (client-initiated renegotiation,
CVE-2011-1473) HIGH on a service, so tls-known-weakness ("TLS service has a known vulnerability", high) fired. The
weakness is a denial-of-service concern the OpenSSL project disputes, not a break of the encryption: NVD scores it
CVSS v2 5.0 MEDIUM (pen ruling 396-Q, research request R19). parse_testssl caps that id at MEDIUM with a plain reason and
keeps testssl's own severity beside ours; the cap only lowers, and it also holds for a tls.json an older run wrote.
Appendix E prints both and the reason. Addresses RFC 5737."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_inventory import SCOPE, write_run                       # noqa: E402
from test_rules import device                                     # noqa: E402

from scanengine import report                                     # noqa: E402
from scanengine.inventory import build                            # noqa: E402
from scanengine import parsers                                    # noqa: E402
from scanengine.parsers import parse_testssl                      # noqa: E402
from scanengine.rules import assign_roles, evaluate, load         # noqa: E402

CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
RENEGO = {"id": "secure_client_renego", "ip": "192.0.2.5/192.0.2.5", "port": "9200", "severity": "HIGH",
          "cve": "CVE-2011-1473", "finding": "VULNERABLE (NOT ok), DoS threat (6 attempts)"}
POODLE = {"id": "POODLE_SSL", "ip": "192.0.2.5/192.0.2.5", "port": "443", "severity": "HIGH",
          "cve": "CVE-2014-3566", "finding": "VULNERABLE, uses SSLv3+CBC"}


def _parse(tmp_path, *rows):
    p = tmp_path / "testssl.json"
    p.write_text(json.dumps(list(rows)))
    return parse_testssl(p)


def test_client_renegotiation_is_medium_with_testssls_own_severity_and_a_plain_reason(tmp_path):
    (row,) = _parse(tmp_path, RENEGO)
    assert row["severity"] == "MEDIUM" and row["tool_severity"] == "HIGH" and row["kind"] == "vulnerability"
    assert "disputed by the OpenSSL project" in row["why"] and "denial-of-service" in row["why"]
    assert row["port"] == 9200 and row["cve"] == "CVE-2011-1473"
    assert parsers.TESTSSL_SEVERITY_CAP == {"secure_client_renego": "MEDIUM"}


def test_the_cap_only_lowers_and_touches_no_other_id(tmp_path):
    medium = dict(RENEGO, severity="MEDIUM")
    a, b = _parse(tmp_path, medium, POODLE)
    assert a["severity"] == "MEDIUM" and "tool_severity" not in a and "why" not in a
    assert b["severity"] == "HIGH" and "tool_severity" not in b                   # POODLE keeps testssl's HIGH
    (c,) = _parse(tmp_path, dict(RENEGO, severity="CRITICAL"))
    assert c["severity"] == "MEDIUM" and c["tool_severity"] == "CRITICAL"


def test_an_older_runs_tls_json_is_capped_when_the_device_is_built(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.5", "mac": "", "seen_by": "tcp"}], {})
    old = {"port": 9200, "id": "secure_client_renego", "kind": "vulnerability", "severity": "HIGH",
           "finding": "VULNERABLE (NOT ok), DoS threat", "cve": "CVE-2011-1473"}
    (tmp_path / "tls.json").write_text(json.dumps({"192.0.2.5": [old]}))
    (d,) = build(tmp_path, {}, SCOPE)
    (issue,) = d["tls_issues"]
    assert issue["severity"] == "MEDIUM" and issue["tool_severity"] == "HIGH" and issue["why"]


def test_no_high_tls_finding_from_client_renegotiation_alone(tmp_path):
    rs = load(CONFIG_RULES)
    (row,) = _parse(tmp_path, RENEGO)
    renego = device("192.0.2.5", ports=(9200,))
    renego["tls_issues"] = [row]
    poodle = device("192.0.2.6", ports=(443,))
    poodle["tls_issues"] = _parse(tmp_path, POODLE)
    devs = [renego, poodle]
    assign_roles(devs, rs.roles)
    found = {f["rule"]: f for f in evaluate(devs, rs.rules)}
    assert [d["id"] for d in found["tls-known-weakness"]["devices"]] == ["192.0.2.6"]


def test_appendix_e_prints_both_severities_and_the_reason(tmp_path):
    import test_report_context as trc
    from scanengine.run import StageState
    from scanengine.site import load_site
    (row,) = _parse(tmp_path, RENEGO)
    trc.make_site(tmp_path)
    site = load_site(trc.SITE, root=tmp_path)
    dev = dict(trc.AGENTED, tls_issues=[row])
    run_dir = trc.plant(tmp_path, artefacts=trc.run_files({"inventory.json": [dev, trc.CAMERA, trc.WORKSTATION]}),
                        stages={**trc.STAGES, "tls": StageState(state="done")})
    ctx = report.build_context(run_dir, site, trc.NOW)
    (r,) = ctx["appendix_tls_ssh"]["tls"]
    assert r["severity"] == "medium" and r["tool_severity"] == "high" and "disputed" in r["why"]
    annex = report.render_annex(ctx)
    cell = annex[annex.index("secure_client_renego"):]
    cell = cell[:cell.index("</tr>")]
    assert "medium (testssl.sh said high)" in cell and "disputed by the OpenSSL project" in cell
