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
    "kubernetes": {"name": "Kubernetes", "match": {"nuclei_template": "kubernetes-version"}, "ends": "end-of-life",
                   "source": "https://endoflife.date/kubernetes", "verified": True,
                   "cycles": {"1.29": date(2025, 2, 28), "1.31": date(2026, 10, 28), "1.33": date(2027, 6, 28)}},
    "vmware-esxi": {"name": "VMware ESXi", "match": {"hypervisor_product_line": "embeddedEsx"}, "ends": "general-support",
                    "source": "https://endoflife.date/esxi", "verified": True, "cycles": {"7.0": date(2025, 4, 2)}},
    "nginx": {"name": "nginx", "match": {"nmap_product": ["nginx"]}, "ends": "end-of-life",
              "source": "https://endoflife.date/nginx",
              "verified": True, "cycles": {"1.18": date(2021, 4, 20)}},
    "apache-httpd": {"name": "Apache HTTP Server", "match": {"nmap_product": ["Apache httpd"]}, "ends": "end-of-life",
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
    assert mine(data) == {} and not any("end-of-life" in w for w in data["warnings"])     # skipped, not failed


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
                 "    ends: end-of-life\n    source: https://endoflife.date/nginx\n    verified: false\n    cycles: {'1.18': 2021-04-20}\n")
    assert eol.load(p) == {} and set(eol.load_all(p)) == {"nginx"}


@pytest.mark.parametrize("bad", ["kev-thing", "Bad Slug", "smb", "x" * 60])
def test_a_slug_a_reader_would_misread_or_that_is_not_plain_is_refused(tmp_path, bad):
    p = tmp_path / "eol.yml"
    p.write_text(f"products:\n  '{bad}':\n    name: X\n    match: {{nmap_product: [x]}}\n"
                 "    ends: end-of-life\n    source: https://endoflife.date/x\n    verified: true\n    cycles: {'1.0': 2020-01-01}\n")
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


# --- review r0 (product-reviewer, c83a4c07) --------------------------------------------------------------------------

PRODUCT = ("products:\n  nginx:\n    name: nginx\n    match: {match}\n    ends: end-of-life\n"
           "    source: https://endoflife.date/nginx\n    verified: true\n    cycles: {{'1.18': 2021-04-20}}\n")


@pytest.mark.parametrize("text", ["products: [\n", "products:\n  nginx: {name: [\n", PRODUCT.format(match="{nmap_product: nginx}"),
                                  PRODUCT.format(match="{nmap_product: [1]}"), PRODUCT.format(match="{nmap_product: []}"),
                                  PRODUCT.format(match="{nuclei_template: [x]}"),
                                  PRODUCT.format(match="{hypervisor_product_line: {a: b}}"),
                                  PRODUCT.format(match="{nmap_product: [nginx]}").replace("end-of-life", "soon")])
def test_m1_a_table_that_is_not_yaml_or_has_a_wrong_value_type_is_a_table_error(tmp_path, text):
    p = tmp_path / "eol.yml"
    p.write_text(text)
    with pytest.raises(eol.EolTableError):
        eol.load(p)


def test_m1_any_error_in_the_check_is_a_warning_and_analyse_goes_on(tmp_path, monkeypatch):
    def broken(*a, **k):
        raise TypeError("unhashable type: 'list'")
    monkeypatch.setattr(eol, "apply", broken)
    _, data = run_all(tmp_path)
    assert mine(data) == {} and "end-of-life check not done: TypeError" in data["warnings"]


@pytest.mark.parametrize("field", ["template-id", "ip"])
def test_s2_a_nuclei_line_whose_template_or_address_is_not_text_is_skipped(tmp_path, field):
    """Directly: inventory.build already fails on a list `ip` before analyse reaches this check (pre-existing, told the pen)."""
    line = json.loads(k8s("192.0.2.21", "v1.29.15"))
    line[field] = [line[field]]
    (tmp_path / "nuclei.jsonl").write_text(json.dumps(line) + "\n" + k8s("192.0.2.22", "v1.29.15") + "\n")
    devs = [{"id": ip, "ips": [ip], "ports": []} for ip in ("192.0.2.21", "192.0.2.22")]
    got = eol._seen(devs, tmp_path, {"kubernetes": TABLE["kubernetes"]})
    assert got == [("kubernetes", "1.29", "192.0.2.22", "192.0.2.22:6443 (v1.29.15)")]


def test_s3_a_hit_carried_from_an_earlier_run_counts_and_says_which_run_checked_it(tmp_path, table):
    line = json.loads(k8s("192.0.2.21", "v1.29.15"))
    line |= {"carried_from": "20261101_010000", "checked_in": "20261101_010000"}
    _, data = run_all(tmp_path, [json.dumps(line)])
    f = k8s_rows(data)["end-of-life:kubernetes-1.29"]
    assert "192.0.2.21:6443 (v1.29.15, as checked in run 20261101_010000)" in f["action"]


def test_s4_the_words_say_upstream_or_general_support_and_never_that_no_fix_exists(tmp_path, table, monkeypatch):
    t = {k: dict(v) for k, v in TABLE.items()}
    t["nginx"]["ends"], t["vmware-esxi"]["ends"] = "end-of-life", "general-support"
    monkeypatch.setattr(eol, "load", lambda path=None: {k: v for k, v in t.items() if v["verified"]})
    product = {"name": "VMware ESXi", "version": "7.0.3", "build": "19482537", "product_line": "embeddedEsx"}
    hosts = dict(HOSTS) | {"192.0.2.30": [vport(443, "https", "", "", [])]}
    hv = {"192.0.2.30": {"verdict": "confirmed", "kinds": ["vmware"], "why": "about", "product": product}}
    _, data = run_all(tmp_path, hosts=hosts, hv=hv)
    got = mine(data)
    ng, esx = got["end-of-life:nginx-1.18"]["action"], got["end-of-life:vmware-esxi-7.0"]["action"]
    assert "reached its upstream end of life on 2021-04-20" in ng and "a Linux distribution may still patch its own build" in ng
    assert "reached the end of general support on 2025-04-02" in esx
    assert all("no more security fixes" not in a for a in (ng, esx))


@pytest.mark.parametrize("days, severity", [(365, "medium"), (366, "high")])
def test_n8_the_365_day_edge(tmp_path, monkeypatch, days, severity):
    from datetime import timedelta
    t = {"nginx": dict(TABLE["nginx"], cycles={"1.18": date(2026, 12, 1) - timedelta(days=days)})}
    monkeypatch.setattr(eol, "load", lambda path=None: t)
    _, data = run_all(tmp_path)
    assert mine(data)["end-of-life:nginx-1.18"]["severity"] == severity


def test_n9_the_shipped_table_reads_nothing_until_r20_verifies_it():
    """Flip this pin in the commit that sets `verified: true` from the laptop's R20 note (403-RULINGS 4)."""
    assert eol.load() == {} and eol.load_all()


@pytest.mark.parametrize("extra, run", [({"carried_from": "20261101_010000"}, "20261101_010000"),
                                        ({"carried_from": "20261101_010000", "checked_in": "20261102_020000-2"},
                                         "20261102_020000-2")])
def test_r1_s1_a_carried_hit_names_its_run_as_inventory_reads_it(tmp_path, extra, run):
    """product r1 S1: checked_in, else carried_from (inventory's fallback); a run id with a "-N" suffix (parsers.RUN_ID_TEXT)."""
    line = json.loads(k8s("192.0.2.21", "v1.29.15")) | extra
    (tmp_path / "nuclei.jsonl").write_text(json.dumps(line) + "\n")
    got = eol._seen([{"id": "192.0.2.21", "ips": ["192.0.2.21"], "ports": []}], tmp_path,
                    {"kubernetes": TABLE["kubernetes"]})
    assert got == [("kubernetes", "1.29", "192.0.2.21", f"192.0.2.21:6443 (v1.29.15, as checked in run {run})")]
