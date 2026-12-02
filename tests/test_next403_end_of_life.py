"""NEXT 403 (pen check of a 1 Dec office run; rulings 403-RULINGS, 2 Dec): software past its vendor's end of life was not
reported. An end-of-life finding comes from a pinned, dated, offline table (scanengine/vulnkb/eol.yml, never a fetch) and
only from an exact version a tool already recorded: nmap's product + version, the kubernetes-version detection's
extracted gitVersion, a confirmed ESXi host's own version (the hypervisor read). Never a guessed OS family, a version-less
service or CPE, or a fuzzy fingerprint. Medium; high when the end-of-life date is more than 365 days before the run
started, and the finding says so. No new probe. Addresses RFC 5737."""
import json
import shutil
from datetime import date
from pathlib import Path

import pytest

from helpers import make_scope
from vuln_fixture import plant_run, vport

try:
    from scanengine import eol
except ImportError:          # RED before the module exists: each test fails on its own
    eol = None
from scanengine.analyse import analyse
from scanengine.report_plan import build_plan

REPO = Path(__file__).resolve().parents[1]
STARTED = "2026-12-01T23:08:31+05:30"
TABLE = {
    "kubernetes": {"name": "Kubernetes", "match": {"nuclei_template": "kubernetes-version"},
                   "source": "https://endoflife.date/kubernetes", "verified": True,
                   "cycles": {"1.29": date(2025, 2, 28), "1.31": date(2026, 10, 28), "1.33": date(2027, 6, 28)}},
    "vmware-esxi": {"name": "VMware ESXi", "match": {"hypervisor_product_line": "embeddedEsx"},
                    "source": "https://endoflife.date/esxi", "verified": True, "cycles": {"7.0": date(2025, 4, 2)}},
    "nginx": {"name": "nginx", "match": {"nmap_product": ["nginx"]}, "source": "https://endoflife.date/nginx",
              "verified": True, "cycles": {"1.18": date(2021, 4, 20)}},
    "apache-httpd": {"name": "Apache HTTP Server", "match": {"nmap_product": ["Apache httpd"]},
                     "source": "https://endoflife.date/apache-http-server", "verified": False,
                     "cycles": {"2.2": date(2017, 7, 11)}},
}


def k8s(ip, version, port="6443", template="kubernetes-version"):
    return json.dumps({"template-id": template, "ip": ip, "port": port, "host": f"https://{ip}:{port}",
                       "matched-at": f"https://{ip}:{port}/version", "extracted-results": [version],
                       "info": {"name": "Kubernetes Version Exposure", "severity": "info", "tags": ["tech", "k8s"]}})


HOSTS = {
    "192.0.2.10": [vport(80, "http", "nginx", "1.18.0", ["cpe:/a:igor_sysoev:nginx:1.18.0"])],
    "192.0.2.11": [vport(80, "http", "nginx", "", ["cpe:/a:igor_sysoev:nginx"])],            # no version: nothing
    "192.0.2.12": [vport(80, "http", "Apache httpd", "2.2.34", [])],                      # an unverified entry
    "192.0.2.21": [vport(6443, "https", "", "", [])],
    "192.0.2.22": [vport(6443, "https", "", "", [])],
}


def run_all(tmp_path, nuclei_lines=(), *, started=STARTED, hosts=HOSTS, monkeypatch=None, hv=None):
    run = plant_run(tmp_path / "run", hosts)
    (run / "nuclei.jsonl").write_text("\n".join(nuclei_lines) + "\n")
    record = ({"started": started} if started else {}) | ({"hypervisor": hv} if hv is not None else {})
    (run / "run.json").write_text(json.dumps(record))                   # the hypervisor read lives in run.json
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(REPO / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns: []\n", encoding="utf-8")
    analyse(run, cfg, make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard")
    return run, json.loads((run / "findings.json").read_text())


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setattr(eol, "load", lambda path=None: {k: v for k, v in TABLE.items() if v["verified"]})


def mine(data):
    return {f["rule"]: f for f in data["findings"] if f["rule"].startswith(eol.RULE_PREFIX)}


def k8s_rows(data):
    return {r: f for r, f in mine(data).items() if r.startswith(eol.RULE_PREFIX + "kubernetes-")}


def test_an_exact_nmap_version_past_its_end_of_life_is_a_finding_and_a_version_less_one_is_not(tmp_path, table):
    _, data = run_all(tmp_path)
    got = mine(data)
    assert set(got) == {"end-of-life:nginx-1.18"}
    f = got["end-of-life:nginx-1.18"]
    assert [d["id"] for d in f["devices"]] == ["192.0.2.10"]                    # 192.0.2.11 has no version
    assert f["title"] == "End-of-life software: nginx 1.18"
    assert "2021-04-20" in f["action"] and "https://endoflife.date/nginx" in f["action"] and "1.18.0" in f["action"]


def test_nmaps_extra_info_after_the_version_still_names_the_product_and_a_longer_name_does_not(tmp_path, table):
    """parsers joins nmap's product, version and extrainfo into `product`: the name is what stands before the version."""
    def port(n, product, version, extra):
        return {"port": n, "proto": "tcp", "service": "http", "version": version, "cpes": [], "scripts": {},
                "cert_sha1": None, "product": " ".join(filter(None, (product, version, extra)))}
    hosts = {"192.0.2.40": [port(80, "nginx", "1.18.0", "(Ubuntu)")],
             "192.0.2.41": [port(80, "nginx proxy", "1.18.0", "")],            # another product whose name starts the same
             "192.0.2.42": [dict(port(80, "nginx", "1.18.0", ""), unconfirmed=True)]}
    _, data = run_all(tmp_path, hosts=hosts)
    f = mine(data)["end-of-life:nginx-1.18"]
    assert [d["id"] for d in f["devices"]] == ["192.0.2.40"]


def test_a_broken_table_is_a_warning_and_analyse_goes_on(tmp_path, monkeypatch):
    def broken(path=None):
        raise eol.EolTableError("eol.yml: no `products` mapping")
    monkeypatch.setattr(eol, "load", broken)
    _, data = run_all(tmp_path)
    assert mine(data) == {} and "end-of-life check not done: EolTableError" in data["warnings"]


def test_high_when_the_date_is_more_than_365_days_before_the_run_started_and_it_says_why(tmp_path, table):
    lines = [k8s("192.0.2.21", "v1.29.15"), k8s("192.0.2.22", "v1.31.4-eks-1a2b3c4")]
    _, data = run_all(tmp_path, lines)
    got = mine(data)
    old, recent = got["end-of-life:kubernetes-1.29"], got["end-of-life:kubernetes-1.31"]
    assert old["severity"] == "high" and "more than 365 days before this scan started (2026-12-01)" in old["action"]
    assert recent["severity"] == "medium" and "less than 365 days before this scan started (2026-12-01)" in recent["action"]
    assert "v1.29.15" in old["action"] and [d["id"] for d in old["devices"]] == ["192.0.2.21"]


def test_a_cycle_not_yet_at_its_end_or_not_in_the_table_is_no_finding(tmp_path, table):
    lines = [k8s("192.0.2.21", "v1.33.1"), k8s("192.0.2.22", "v1.40.0")]
    _, data = run_all(tmp_path, lines)
    assert k8s_rows(data) == {}


@pytest.mark.parametrize("value", ["1.29", "v1.29.x", "1.29.15; rm", "", "kubernetes", "v" + "1" * 300, 7])
def test_only_a_whole_recorded_version_counts(tmp_path, table, value):
    _, data = run_all(tmp_path, [k8s("192.0.2.21", value)])
    assert k8s_rows(data) == {}


def test_another_templates_extracted_version_is_not_read(tmp_path, table):
    _, data = run_all(tmp_path, [k8s("192.0.2.21", "v1.29.15", template="some-other-version")])
    assert k8s_rows(data) == {}


def test_a_confirmed_esxi_hosts_own_version_counts_a_kept_or_unconfirmed_read_does_not(tmp_path, table):
    product = {"name": "VMware ESXi", "version": "7.0.3", "build": "19482537", "product_line": "embeddedEsx"}
    hosts = {"192.0.2.30": [vport(443, "https", "", "", [])], "192.0.2.31": [vport(443, "https", "", "", [])]}
    hv = {"192.0.2.30": {"verdict": "confirmed", "kinds": ["vmware"], "why": "about", "product": product},
          "192.0.2.31": {"verdict": "kept", "kinds": ["vmware"], "why": "no answer", "product": product}}
    _, data = run_all(tmp_path, hosts=hosts, hv=hv)
    f = mine(data)["end-of-life:vmware-esxi-7.0"]
    assert [d["id"] for d in f["devices"]] == ["192.0.2.30"] and f["severity"] == "high"
    assert "7.0.3" in f["action"] and "build 19482537" in f["action"]


def test_no_run_start_is_no_end_of_life_finding(tmp_path, table):
    _, data = run_all(tmp_path, started=None)
    assert mine(data) == {}


def test_each_cycle_is_its_own_fix_first_item_and_no_reader_misreads_its_id(tmp_path, table):
    run, data = run_all(tmp_path, [k8s("192.0.2.21", "v1.29.15")])
    plan = build_plan(json.loads((run / "inventory.json").read_text()), data["findings"], [])
    items = {it.key: it for it in plan.items}
    assert {"f:end-of-life:nginx-1.18", "f:end-of-life:kubernetes-1.29"} <= set(items)
    assert not items["f:end-of-life:kubernetes-1.29"].kev and items["f:end-of-life:kubernetes-1.29"].sure


# --- the shipped table ----------------------------------------------------------------------------------------------

def test_the_shipped_table_is_dated_sourced_and_offline():
    text = (REPO / "scanengine" / "vulnkb" / "eol.yml").read_text()
    head = "\n".join(line for line in text.splitlines() if line.startswith("#"))
    assert "endoflife.date" in head and "as of" in head.lower() and "never fetched" in head.lower()
    raw = eol.load_all()
    assert raw and all(p["source"].startswith("https://") and p["cycles"] for p in raw.values())
    for slug, p in raw.items():
        assert eol.SLUG.fullmatch(slug) and not eol.MISREAD.search(slug)
        assert all(eol.CYCLE.fullmatch(c) and isinstance(d, date) for c, d in p["cycles"].items())
        assert set(p["match"]) <= {"nmap_product", "nuclei_template", "hypervisor_product_line"}
    assert "lighttpd" not in raw and "openssh" not in raw                     # no vendor end-of-life date (403-RULINGS 3)


def test_an_unverified_product_is_never_read(tmp_path):
    """403-RULINGS 4: until the laptop's R20 note checks a product's dates it carries `verified: false` and load() skips
    it; load_all() is for the table test only."""
    p = tmp_path / "eol.yml"
    p.write_text("products:\n  nginx:\n    name: nginx\n    match: {nmap_product: [nginx]}\n"
                 "    source: https://endoflife.date/nginx\n    verified: false\n    cycles: {'1.18': 2021-04-20}\n")
    assert eol.load(p) == {} and set(eol.load_all(p)) == {"nginx"}


@pytest.mark.parametrize("bad", ["kev-thing", "Bad Slug", "smb", "x" * 60])
def test_a_slug_a_reader_would_misread_or_that_is_not_plain_is_refused(tmp_path, bad):
    p = tmp_path / "eol.yml"
    p.write_text(f"products:\n  '{bad}':\n    name: X\n    match: {{nmap_product: [x]}}\n"
                 "    source: https://endoflife.date/x\n    verified: true\n    cycles: {'1.0': 2020-01-01}\n")
    with pytest.raises(eol.EolTableError):
        eol.load(p)


# --- the readers, directly (each holds even when inventory's own rules would already have dropped the record) ----------

def test_nmap_name_is_what_stands_before_the_whole_version():
    assert eol._nmap_name({"product": "nginx 1.18.0 (Ubuntu)", "version": "1.18.0"}) == "nginx"
    assert eol._nmap_name({"product": "nginx 1.18.0", "version": "1.18.0"}) == "nginx"
    assert eol._nmap_name({"product": "nginx 1.18.0x", "version": "1.18.0"}) is None      # not the whole version
    assert eol._nmap_name({"product": "nginx", "version": ""}) is None
    assert eol._nmap_name({"product": None, "version": "1.18.0"}) is None


@pytest.mark.parametrize("version", ["1.18.x", "v1.18.0", "1.18.0-custom", "release 1.18.0", "1.18"])
def test_an_nmap_version_that_is_not_only_numbers_is_not_read(version):
    dev = {"id": "192.0.2.10", "ips": ["192.0.2.10"],
           "ports": [{"port": 80, "product": f"nginx {version}", "version": version}]}
    got = eol._seen([dev], Path("/nonexistent-run"), {k: v for k, v in TABLE.items() if k == "nginx"})
    assert got == ([("nginx", "1.18", "192.0.2.10", "192.0.2.10:80 (1.18)")] if version == "1.18" else [])


def test_a_hypervisor_product_on_a_read_that_is_not_confirmed_is_not_read():
    product = {"version": "7.0.3", "build": "19482537", "product_line": "embeddedEsx"}
    devs = [{"id": f"192.0.2.3{i}", "ips": [f"192.0.2.3{i}"], "ports": [], "hypervisor": {"verdict": v, "product": product}}
            for i, v in enumerate(("confirmed", "kept", "reading", "cleared"))]
    got = eol._seen(devs, Path("/nonexistent-run"), {k: v for k, v in TABLE.items() if k == "vmware-esxi"})
    assert got == [("vmware-esxi", "7.0", "192.0.2.30", "192.0.2.30 (7.0.3, build 19482537)")]
