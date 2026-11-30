"""HYPERVISOR-CHECK-30N step 5c (plan v4 §7 + §10 §7): vmsa_builds.yml and the build match for a confirmed ESXi host.
Made-up data only (CVE-2099-*), until R18's reviewed seed lands. Every row is built at banner level (§10 §7 MUST:
until Swayam rules, product-build reads like a banner: never high, a KEV one is medium "check first")."""
import pytest

from scanengine.vulnkb import vmsa
from scanengine.vulnkb.model import BANNER_ONLY

ESXI = "192.0.2.10"
GOOD = {"vmsa": "VMSA-2099-0001", "cve": ["CVE-2099-0001", "CVE-2099-0002"], "product": "esxi", "branch": "8.0",
        "fixed_build": 50000000, "workaround": "none", "source": "made-up test entry", "review": "test fixture"}


def write(tmp_path, entries, header="source: \"test\"\n"):
    import yaml
    p = tmp_path / "vmsa_builds.yml"
    p.write_text(header + yaml.safe_dump({"entries": entries}))
    return p


def esxi_device(build="22000000", version="8.0.2", line="embeddedEsx", ports=(443, 902), verdict="confirmed"):
    return {"id": ESXI, "ips": [ESXI], "ports": [{"port": p, "proto": "tcp"} for p in ports],
            "hypervisor": {"verdict": verdict, "kinds": ["vmware"], "why": "about",
                           "product": {"name": "VMware ESXi", "full_name": f"VMware ESXi {version} build-{build}",
                                       "version": version, "build": build, "api_type": "HostAgent",
                                       "product_line": line}}}


class Store:
    """Only what the match joins: KEV and EPSS by CVE id, and the CVE record's CVSS."""
    def __init__(self, kev=(), epss=None, cvss=None):
        self.kev, self.epss, self.cvss = set(kev), epss or {}, cvss or {}

    def is_kev(self, cve):
        return cve in self.kev

    def get_epss(self, cve):
        from types import SimpleNamespace
        return SimpleNamespace(score=self.epss[cve], percentile=0.5) if cve in self.epss else None

    def get_cve(self, cve):
        from types import SimpleNamespace
        if cve not in self.cvss:
            return None
        return SimpleNamespace(cvss_score=self.cvss[cve], cvss_version="3.1")


# --- the loader -------------------------------------------------------------------------------------------------------

def test_a_good_entry_loads(tmp_path):
    table = vmsa.load(write(tmp_path, [GOOD]))
    assert table.errors == [] and len(table.entries) == 1
    e = table.entries[0]
    assert (e.vmsa, e.cves, e.product, e.branch, e.fixed_build, e.workaround) == (
        "VMSA-2099-0001", ("CVE-2099-0001", "CVE-2099-0002"), "esxi", "8.0", 50000000, "none")


@pytest.mark.parametrize("bend", [
    {"source": ""}, {"review": "pending"}, {"review": ""}, {"cve": []}, {"cve": ["not-a-cve"]}, {"cve": "CVE-2099-0001"},
    {"product": "workstation"}, {"branch": "8"}, {"branch": 8.0}, {"fixed_build": "22380479"}, {"fixed_build": 0},
    {"fixed_build": True}, {"workaround": "reboot"}, {"vmsa": ""}, {"extra": 1},
    {"review": "pending R18"}, {"review": "TODO"}, {"review": "unreviewed"}, {"vmsa": "VMSA 2099 1"},
])
def test_an_entry_that_is_not_well_formed_is_refused_and_named(tmp_path, bend):
    bad = {**GOOD, **bend}
    table = vmsa.load(write(tmp_path, [bad, {**GOOD, "vmsa": "VMSA-2099-0002"}]))
    assert [e.vmsa for e in table.entries] == ["VMSA-2099-0002"]
    assert len(table.errors) == 1 and "entry 1" in table.errors[0]


@pytest.mark.parametrize("text", ["entries: nope\n", "- a\n", ":\n  bad: [\n", ""])
def test_a_file_that_is_not_a_table_loads_nothing_with_a_reason(tmp_path, text):
    p = tmp_path / "vmsa_builds.yml"
    p.write_text(text)
    table = vmsa.load(p)
    assert table.entries == () and table.errors


def test_a_missing_file_loads_nothing_with_a_reason(tmp_path):
    table = vmsa.load(tmp_path / "absent.yml")
    assert table.entries == () and table.errors


def test_the_shipped_file_loads_clean():
    table = vmsa.load(vmsa.VMSA_FILE)
    assert table.errors == []


# --- the match --------------------------------------------------------------------------------------------------------

def rows(device, entries, store=None):
    return [r.to_json() for r in vmsa.match([device], vmsa.Table(tuple(entries), []), store or Store())]


def entry(**kw):
    return vmsa._entry({**GOOD, **kw})


def test_a_build_below_the_fixed_build_gives_one_banner_row_per_cve():
    got = rows(esxi_device(build="22000000"), [entry()], Store(epss={"CVE-2099-0001": 0.3}, cvss={"CVE-2099-0001": 9.8}))
    assert [r["cve"] for r in got] == ["CVE-2099-0001", "CVE-2099-0002"]
    r = got[0]
    assert (r["device"], r["port"], r["source"], r["confidence"], r["status"]) == (ESXI, 443, "vmsa", "banner", BANNER_ONLY)
    assert r["epss"] == 0.3 and r["cvss"] == 9.8 and r["kev"] is False
    assert r["note"] == "VMSA-2099-0001: build 22000000 is below the fixed build 50000000 (ESXi 8.0)"


def test_a_kev_cve_keeps_its_flag_and_stays_banner_level():
    (r, _) = rows(esxi_device(), [entry()], Store(kev={"CVE-2099-0001"}))
    assert r["kev"] is True and r["confidence"] == "banner" and r["status"] == BANNER_ONLY


@pytest.mark.parametrize("build", ["50000000", "50000001", "90000000"])
def test_a_build_at_or_above_the_fixed_build_gives_none(build):
    assert rows(esxi_device(build=build), [entry()]) == []


@pytest.mark.parametrize("device", [
    esxi_device(version="7.0.3"),                          # another branch
    esxi_device(build=""), esxi_device(build="22a"), esxi_device(build="-1"),     # no clean build: never guessed
    esxi_device(line="ws"),                                # Workstation: not ESXi
    esxi_device(verdict="kept"),                           # not confirmed
    {**esxi_device(), "hypervisor": None},
    {**esxi_device(), "hypervisor": "odd"},
])
def test_anything_but_a_confirmed_esxi_build_on_the_branch_gives_none(device):
    assert rows(device, [entry()]) == []


def test_a_vcenter_entry_is_not_matched_until_its_build_kb_is_in():
    assert rows(esxi_device(), [entry(product="vcenter")]) == []


def test_an_slp_workaround_entry_says_the_workaround_may_be_in_place_when_427_was_not_seen():
    (r,) = rows(esxi_device(), [entry(cve=["CVE-2099-0003"], workaround="disable SLP")])
    assert "workaround may be in place: 427 not seen open" in r["note"]
    (r,) = rows(esxi_device(ports=(427, 443, 902)), [entry(cve=["CVE-2099-0003"], workaround="disable SLP")])
    assert "workaround" not in r["note"]


def test_two_entries_naming_one_cve_give_one_row():
    got = rows(esxi_device(), [entry(), entry(vmsa="VMSA-2099-0009", fixed_build=60000000)])
    assert sorted(r["cve"] for r in got) == ["CVE-2099-0001", "CVE-2099-0002"]


# --- the vulns step ---------------------------------------------------------------------------------------------------

def test_the_vulns_step_adds_the_rows_and_counts_them(tmp_path, monkeypatch):
    from scanengine import vulns
    monkeypatch.setattr(vmsa, "VMSA_FILE", write(tmp_path, [GOOD]))
    got, refused = vulns.vmsa_rows([esxi_device()], Store())
    assert [r.cve for r in got] == ["CVE-2099-0001", "CVE-2099-0002"] and refused == 0


def test_the_vulns_step_counts_refused_entries(tmp_path, monkeypatch):
    from scanengine import vulns
    monkeypatch.setattr(vmsa, "VMSA_FILE", write(tmp_path, [{**GOOD, "review": "pending"}]))
    got, refused = vulns.vmsa_rows([esxi_device()], Store())
    assert got == [] and refused == 1


# --- review f86352c6 ---------------------------------------------------------------------------------------------------

def test_a_repeated_key_in_an_entry_is_refused_not_last_wins(tmp_path):
    p = tmp_path / "vmsa_builds.yml"
    p.write_text("entries:\n  - {vmsa: VMSA-2099-0001, cve: [CVE-2099-0001], product: esxi, branch: '8.0', "
                 "fixed_build: 50000000, fixed_build: 1, workaround: none, source: s, review: r}\n")
    table = vmsa.load(p)
    assert table.entries == () and table.errors and "repeated key" in table.errors[0]


def test_two_entries_for_one_advisory_and_branch_are_both_refused(tmp_path):
    table = vmsa.load(write(tmp_path, [GOOD, {**GOOD, "fixed_build": 60000000}]))
    assert table.entries == () and len(table.errors) == 2


def test_an_unconfirmed_or_udp_427_is_not_seen_open():
    for port in ({"port": 427, "proto": "tcp", "unconfirmed": True}, {"port": 427, "proto": "udp"}):
        d = esxi_device()
        d["ports"].append(port)
        (r,) = rows(d, [entry(cve=["CVE-2099-0003"], workaround="disable SLP")])
        assert "workaround may be in place" in r["note"], port


def test_counts_appear_only_when_there_is_something_and_refusals_stay_internal(tmp_path, monkeypatch, capsys):
    from scanengine import run as run_mod, vulns
    monkeypatch.setattr(vmsa, "VMSA_FILE", write(tmp_path, [{**GOOD, "review": "pending"}]))
    assert vulns.vmsa_counts(0, 0) == {}
    assert vulns.vmsa_counts(2, 1) == {"vmsa_rows": 2, "vmsa_refused": 1}
    assert "vmsa_refused" in run_mod.COUNTS_NOT_SHOWN and "vmsa_rows" not in run_mod.COUNTS_NOT_SHOWN
    vulns.vmsa_rows([esxi_device()], Store())
    assert "entry 1" in capsys.readouterr().err                 # the reason goes to the analyst's log


def test_merge_counts_only_rows_added_and_never_revives_a_ruled_out_cve():
    from scanengine import vulns
    from scanengine.vulnkb.model import VulnFinding
    nvd = VulnFinding(device=ESXI, port=443, cve="CVE-2099-0001", source="nvd", confidence="banner", cvss=None,
                      kev=False, epss=None, status=BANNER_ONLY)
    hv = rows_objs = vmsa.match([esxi_device()], vmsa.Table((entry(),), []), Store())
    ruled = [type("R", (), {"device": ESXI, "port": 443, "cve": "CVE-2099-0002"})()]
    merged, added = vulns.merge_vmsa([nvd], ruled, hv)
    assert added == 0 and [f.source for f in merged] == ["nvd"]
