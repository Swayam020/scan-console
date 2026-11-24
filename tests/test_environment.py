"""`scanengine/environment.py`: the environment descriptor, `sites/<site>/env.json` (M7 Tasks 2 and
3, spec §8d step 2a) — one Fact per kind, each naming the file or command it was read from, so every
item the run page and the report repeat has something behind it.

Task 2 is the container plus the two kinds `os` and `init`; Task 3 is the rest of the probe set, one
row of the plan's table per kind. The module's only I/O is the injected `Probes`, so no test here
opens a real `/etc` file, runs a real `ps` or reads this host's environment: an empty seam is a host
where every probe failed, and a probe that failed yields no fact — never a guess, and not a
placeholder either, which is why a kind with no fact has no key at all in the serialised file. Two
kinds have no probe at all in v0 (`directory`, `outbound`) and one reads the knowledge base through
`vulns.kb_path()` rather than through the seam, so those three answer with the basis for what they do
not know; the kinds a probe decides stay absent when it said nothing. The three places a probe reaches
outside the seam — `tools.inventory`, `tools.has_raw_caps`/`getcap`, `shutil.disk_usage` — are planted
for every test here, so none of them runs a binary or stats a real disk. Writes go through
`env.json.tmp` and `os.replace`, so no test leaves a temporary behind either. Descriptors are written
into a site folder under `tmp_path`; this repo's own `sites/` is never written to. `age_hours` is
offset-aware, so the age tests use a real timezone (Europe/Berlin) and the two instants either side of
a clock change. No network, no tools, no client names, only RFC 5737 addresses.
"""
import dataclasses
import json
import os
import shutil
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
import yaml

from scanengine import parsers, tools
from scanengine.environment import (DESCRIPTOR_VERSION, ENV_FILE, KINDS, Descriptor, Fact, Probes,
                                    age_hours, confirm, detect, load, write)
from scanengine.site import Site, load_site
from scanengine.vulnkb.store import FeedMeta, VulnStore
from scanengine.vulns import kb_as_of

SITE = "lab"
NOW = datetime(2026, 11, 15, 9, 0, tzinfo=timezone(timedelta(hours=1)))
OPERATOR = "ada"

OS_PATH = "/etc/os-release"                    # the one file the `os` probe reads
INIT_ARGV = ["ps", "-p", "1", "-o", "comm="]   # and the one command the `init` probe runs
OS_RELEASE = ('NAME="Lab OS"\n'
              'ID=labos\n'
              'VERSION_ID="12.3"\n'
              'PRETTY_NAME="Lab OS 12.3 LTS"\n'
              'VERSION_CODENAME=lablab\n')     # a key the descriptor has no kind for
OS_VALUE = {"id": "labos", "version_id": "12.3", "pretty_name": "Lab OS 12.3 LTS"}
INIT = "systemd"
DENIED = PermissionError(13, "Permission denied")   # how the probe sees an unreadable file

# --- Task 3: one plantable answer per kind the probe set reads. An unplanted path or argv is a
# probe that failed (no file, no binary), which is how the seam says "this host said nothing".
VIRT_ARGV = ["systemd-detect-virt"]                        # the first thing the host is asked
DMI_PRODUCT_PATH = "/sys/class/dmi/id/product_name"        # what the hypervisor left in its DMI
DMI_VENDOR_PATH = "/sys/class/dmi/id/sys_vendor"           # and the other file it may have said
DMI_PRODUCT = "Virtual Machine"
IP_ARGV = ["ip", "-4", "-o", "addr", "show"]               # discover.py:20-21 reads this same argv
IP_OUT = ("2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n"
          "3: eth1    inet 198.51.100.10/24 brd 198.51.100.255 scope global eth1\n")
RESOLV_PATH = "/etc/resolv.conf"
RESOLV_CONF = "nameserver 192.0.2.53\nsearch lab.example\nnameserver 198.51.100.53\n"
KRB5_PATH = "/etc/krb5.conf"
REALM = "LAB.EXAMPLE"
KRB5_CONF = ("[libdefaults]\n"
             f"    default_realm = {REALM}\n"
             "[realms]\n"
             f"    {REALM} = {{ kdc = 192.0.2.53 }}\n")
TIMEDATECTL_ARGV = ["timedatectl", "show"]
TIMEDATE_SYNCED = "IdletimeUSec=Sun 2026-11-15 08:59:58 CET\nNTPSynchronized=yes\n"
TIMEDATE_LOST = "IdletimeUSec=Sun 2026-11-15 08:59:58 CET\nNTPSynchronized=no\n"
NO_BINARY = FileNotFoundError(2, "No such file or directory")   # a probe whose binary is not there
MEMINFO_PATH = "/proc/meminfo"
MEMINFO = "MemTotal:       16384000 kB\nMemFree:         819200 kB\nSwapTotal:             0 kB\n"
MEM_TOTAL_KB = 16384000                                    # kB as the file's own kB, not bytes

Usage = namedtuple("Usage", "total used free")             # what shutil.disk_usage answers with
DISK = Usage(total=200_000_000_000, used=150_000_000_000, free=50_000_000_000)

# `tools` as the host that found these and no others; `privileged` is the raw-socket answer, which
# a real inventory computes through tools.has_raw_caps (getcap) and which the `privilege` kind copies
TOOL_INVENTORY = {
    "nmap": tools.ToolInfo("nmap", "/usr/bin/nmap", True, "7.95"),
    "naabu": tools.ToolInfo("naabu", "/usr/bin/naabu", False, "2.3.0"),
    "nuclei": tools.ToolInfo("nuclei", "/usr/bin/nuclei", False, "3.3.7"),
    "arp-scan": tools.ToolInfo("arp-scan", "/usr/bin/arp-scan", True, "1.9.5"),
    "httpx": tools.ToolInfo("httpx", None, False), "nxc": tools.ToolInfo("nxc", None, False),
    "testssl": tools.ToolInfo("testssl", None, False),
    "ssh-audit": tools.ToolInfo("ssh-audit", None, False)}
CAPPED = ["/usr/bin/nmap", "/usr/bin/arp-scan"]            # the two with cap_net_raw on them
TOOLS_VALUE = {name: info.version for name, info in TOOL_INVENTORY.items()}


def plant_tools(monkeypatch, *, privileged=("nmap", "arp-scan"), euid=1000):
    """`tools` as one host, served both ways the probe may read it: through
    `tools.inventory(probe=True)` (scanengine/tools.py:144-159), whose `privileged` flag comes from
    `tools.has_raw_caps` (`:89-99`, getcap at `:96`) — planted here to agree with the inventory, so
    the probe may use either — and through `tools.find`, which answers the same paths. Nothing here
    runs a binary or asks the real kernel for our euid; the call returns the `probe` flags it was
    called with, so a test can see the probing inventory was asked for."""
    answer = {name: tools.ToolInfo(name, info.path, name in privileged, info.version)
              for name, info in TOOL_INVENTORY.items()}
    seen = []

    def inventory(search=None, probe=False):
        seen.append(probe)
        return dict(answer)

    monkeypatch.setattr(tools, "inventory", inventory)
    monkeypatch.setattr(tools, "has_raw_caps",
                        lambda path, run=None: any(i.path == path and i.privileged
                                                   for i in answer.values()))
    monkeypatch.setattr(tools, "find", lambda name, search=None: answer[name].path)
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    return seen


@pytest.fixture(autouse=True)
def host_tools(monkeypatch):
    """Every test in this file sees the same tools and the same unprivileged euid, so a detection of
    a host that answers nothing is the same detection on a CI box and on a laptop."""
    return plant_tools(monkeypatch)


@pytest.fixture(autouse=True)
def no_real_disk(monkeypatch):
    """`capacity` stats the runs dir; the test host's free bytes are nobody's fact."""
    monkeypatch.setattr(shutil, "disk_usage", lambda path: DISK)


def kb_store(path: Path, feeds: tuple[tuple[str, str], ...]) -> Path:
    """A knowledge base holding exactly these `feed, day` meta rows, so a `kb` fact can only name
    what that store really has. The rows are named the way the importers name them (`nvd-2025`,
    `oval-noble-cve`, `kev`, `epss`), which `kb_as_of` matches by prefix."""
    store = VulnStore(path)
    store.initialize()
    for feed, day in feeds:
        store.set_meta(FeedMeta(feed, f"https://example.invalid/{feed}", f"{day}T09:00:00+00:00",
                                f"{day}T00:00:00.000", None, None, "synthetic", "synthetic"))
    store.close()
    return path


BERLIN = ZoneInfo("Europe/Berlin")
AUTUMN_NOON = datetime(2026, 10, 25, 12, 0, tzinfo=BERLIN)     # +01:00: after the clocks went back
SPRING_MORNING = datetime(2026, 3, 29, 3, 30, tzinfo=BERLIN)   # +02:00: into the skipped hour


class Seam:
    """The probes as the tests plant them: files and commands to answer with, plus the environment to
    read. Nothing planted is a probe that failed — the way it fails on a host without the file or the
    binary — and a planted Exception is raised as that error, so a permission problem is injectable."""

    def __init__(self, files=None, commands=None, environ=None):
        self.files = dict(files or {})
        self.commands = {" ".join(a): v for a, v in (commands or {}).items()}
        self.environ = dict(environ or {})
        self.reads: list[str] = []
        self.runs: list[list[str]] = []

    def read_file(self, path):
        self.reads.append(path)
        return self._answer(self.files.get(path), path)

    def run_argv(self, argv):
        self.runs.append(list(argv))
        return self._answer(self.commands.get(" ".join(argv)), argv)

    @staticmethod
    def _answer(got, asked):
        if isinstance(got, BaseException):
            raise got
        if got is None:
            raise FileNotFoundError(f"nothing planted for {asked}")
        return got

    @property
    def probes(self) -> Probes:
        return Probes(read_file=self.read_file, run_argv=self.run_argv, environ=self.environ)


def probed(*, os_release=OS_RELEASE, init=INIT, environ=None, files=None,
           commands=None) -> Seam:
    """A seam answering every probe of a host that has something to say about itself, with any one
    answer replaceable by path or by argv — including by an Exception, which is how a test fails that
    one probe. `files`/`commands` are how a test plants Task 3's kinds: `{DMI_PRODUCT_PATH: DENIED}`
    makes that one read fail and leaves every other answer standing. `kb` is not here: it reads the
    store `SCAN_VULNKB` points at, which `tests/conftest.py` points at a path that does not exist."""
    # A dict key has to be hashable, so the planted argv is keyed as a tuple; the seam joins each key
    # back with spaces, which is the string `run_argv` looks a command up by.
    planted_files = {OS_PATH: os_release, DMI_PRODUCT_PATH: DMI_PRODUCT, RESOLV_PATH: RESOLV_CONF,
                     KRB5_PATH: KRB5_CONF, MEMINFO_PATH: MEMINFO}
    planted_files.update(files or {})
    planted_commands = {tuple(INIT_ARGV): init, tuple(VIRT_ARGV): "kvm", tuple(IP_ARGV): IP_OUT,
                        tuple(TIMEDATECTL_ARGV): TIMEDATE_SYNCED}
    planted_commands.update(commands or {})
    return Seam(files=planted_files, commands=planted_commands,
                environ={"USER": OPERATOR} if environ is None else environ)


def descriptor(detected_at: str, **over) -> Descriptor:
    """A descriptor with the one `os` fact, for the reads and writes that are only about the file."""
    fields = {"version": DESCRIPTOR_VERSION, "site": SITE, "detected_at": detected_at,
              "operator": OPERATOR,
              "facts": {"os": Fact(kind="os", value=OS_VALUE, source=f"file:{OS_PATH}")}}
    fields.update(over)
    return Descriptor(**fields)


def site_at(where: Path, allow: str, name: str = SITE) -> Site:
    """A real site under `where`, read back through the loader, with one line in its scope: env.json
    belongs in its dir, and `interfaces` asks that dir's scope whether the scanner is on the subnet."""
    d = where / "sites" / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "UTC", "siem": {"type": "none"},
           "nuclei_templates": "~/nuclei-templates",
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in {"scope.allow": f"{allow}\n", "scope.deny": "",
                        "scope.fragile": ""}.items():
        (d / fname).write_text(text, encoding="utf-8")
    return load_site(name, root=where / "sites")


@pytest.fixture
def site(tmp_path):
    """The one site most of these tests need: in scope on TEST-NET-1, under tmp_path."""
    return site_at(tmp_path, "192.0.2.0/24")


# --- the container ------------------------------------------------------------

def test_the_module_names_the_twelve_kinds_the_spec_lists():
    assert KINDS == ("virtualisation", "os", "init", "privilege", "interfaces", "dns", "directory",
                     "timesync", "outbound", "capacity", "tools", "kb")
    assert ENV_FILE == "env.json" and DESCRIPTOR_VERSION == 1


def test_a_fact_carries_the_thing_it_was_read_from_and_starts_unconfirmed():
    f = Fact(kind="os", value=OS_VALUE, source=f"file:{OS_PATH}")
    assert (f.kind, f.value, f.source) == ("os", OS_VALUE, f"file:{OS_PATH}")
    assert f.confirmed is False and f.confirmed_by is None and f.confirmed_at is None
    with pytest.raises(dataclasses.FrozenInstanceError):
        f.confirmed = True            # a fact is a record of one moment, not a mutable status


def test_probes_are_the_only_io_seam():
    p = Probes(read_file=lambda path: "", run_argv=lambda argv: "", environ={})
    assert [f.name for f in dataclasses.fields(p)] == ["read_file", "run_argv", "environ"]


def test_detect_writes_no_file_itself(site):
    """`detect` only finds; `scan doctor` decides when a site's env.json is rewritten."""
    detect(site, probed().probes, now=NOW)
    assert not (site.dir / ENV_FILE).exists()


def test_a_detection_with_no_user_named_still_carries_a_str_operator(site):
    """`operator` is a str whether or not the injected environment names a user; a detection with no
    user to name still has to serialise, so nothing may put None in that field."""
    assert isinstance(detect(site, probed(environ={}).probes, now=NOW).operator, str)


# --- the two kinds Task 2 probes ----------------------------------------------

def test_the_os_fact_is_the_file_it_read(site):
    s = probed()
    d = detect(site, s.probes, now=NOW)
    fact = d.facts["os"]
    assert fact.kind == "os"
    assert fact.value == OS_VALUE                        # verbatim ID, VERSION_ID, PRETTY_NAME
    assert fact.value["pretty_name"] == "Lab OS 12.3 LTS"
    assert fact.source == f"file:{OS_PATH}"
    assert s.reads.count(OS_PATH) == 1                   # asked for that one file, once


def test_the_init_fact_is_the_command_it_ran(site):
    s = probed(init=f"{INIT}\n")                         # a real ps ends its line with a newline
    fact = detect(site, s.probes, now=NOW).facts["init"]
    assert s.runs.count(INIT_ARGV) == 1                  # that argv, once, and no shell in front
    assert fact.kind == "init"
    assert fact.source == "probe:ps -p 1 -o comm="
    assert INIT in str(fact.value) and str(fact.value) == str(fact.value).strip()


def test_what_a_host_did_not_answer_is_missing_in_the_kinds_own_order(site):
    d = detect(site, probed(files={MEMINFO_PATH: DENIED},
                            commands={tuple(TIMEDATECTL_ARGV): NO_BINARY}).probes, now=NOW)
    assert {"capacity", "timesync"} <= set(d.missing())
    assert d.missing() == [k for k in KINDS if k not in d.facts]   # in KINDS' own order


def test_a_read_that_raises_leaves_the_kind_out_of_the_file_too(site):
    """No readable `/etc/os-release`, no `os` fact — and so no `"os"` key a reader could mistake for
    a host that had said something about its OS."""
    d = detect(site, probed(os_release=DENIED).probes, now=NOW)
    assert "os" not in d.facts and "os" in d.missing()
    assert "init" in d.facts                             # the other probe still answered
    assert "os" not in json.loads(write(site.dir, d).read_text(encoding="utf-8"))["facts"]


def test_a_command_that_raises_leaves_init_out(site):
    d = detect(site, probed(init=FileNotFoundError(2, "No such file or directory")).probes, now=NOW)
    assert "init" not in d.facts and "init" in d.missing()
    assert d.facts["os"].value == OS_VALUE


def test_every_probe_failing_still_yields_a_descriptor_that_writes(site, monkeypatch):
    """A host that says nothing is a descriptor of gaps, not a detection that raised: the doctor
    still has to be able to say so, so the descriptor writes and loads. Every kind a probe decides
    is a gap; the kinds with no probe to fail answer with the basis for what they do not know — a
    `privilege` of nothing capped, a `directory` nobody probed, an `outbound` nobody probed, a `kb`
    whose store is not there. Not one of them is a guess; see the table in the plan's Task 3."""
    plant_tools(monkeypatch, privileged=())              # binaries found, getcap found none capped
    d = detect(site, Seam().probes, now=NOW)             # every read and every argv raises
    assert set(d.missing()) == set(KINDS) - {"privilege", "directory", "outbound", "kb", "tools"}
    assert d.facts["privilege"].value == {"route": "none"}   # getcap ran, found nothing capped
    assert d.facts["directory"].value == {"hint": "unknown", "basis": "not probed"}
    assert d.facts["outbound"].value == {"route": "unknown",
                                         "basis": "not probed without --probe"}
    assert d.facts["kb"].value == {"absent": True}       # and it says which store that is about
    assert load(site.dir) is None                        # nothing written yet
    write(site.dir, d)
    assert load(site.dir) == d                           # a descriptor of gaps still round-trips


# --- the probe set (Task 3) ----------------------------------------------------
#
# One test per row of the plan's table. Each one plants the answer that kind reads and then asks two
# things: what the value is, and what the `source` cites — a fact with no source behind it is the
# guess this module never makes. The third question every row asks is how it degrades: a file that
# could not be read or a binary that is not there leaves the kind out, listed in `missing()`.

def test_a_host_answering_every_probe_leaves_no_gap_and_nothing_confirmed(site):
    d = detect(site, probed().probes, now=NOW)
    assert set(d.facts) == set(KINDS)                    # every one of the twelve has something
    assert d.missing() == []                             # behind it, so there is no gap to name
    assert set(d.unconfirmed()) == set(KINDS)            # no operator has vouched for any of them


def test_a_virtual_host_names_the_probe_that_said_so(site):
    fact = detect(site, probed().probes, now=NOW).facts["virtualisation"]
    assert fact.value["kind"] == "virtual"
    assert fact.source == "probe:systemd-detect-virt"    # the first thing the host was asked


def test_a_dmi_product_name_proves_the_same_on_its_own(site):
    """`systemd-detect-virt` is not on every host; the file the hypervisor left behind is."""
    fact = detect(site, probed(commands={tuple(VIRT_ARGV): NO_BINARY}).probes,
                  now=NOW).facts["virtualisation"]
    assert fact.value == {"kind": "virtual", "product": DMI_PRODUCT}
    assert fact.source == f"file:{DMI_PRODUCT_PATH}"


def test_a_dmi_file_that_read_and_said_nothing_is_bare_metal(site):
    """`bare-metal` is what two files that read, and said nothing, add up to — not what a host that
    answered nothing at all is called."""
    s = probed(commands={tuple(VIRT_ARGV): NO_BINARY},
               files={DMI_PRODUCT_PATH: "", DMI_VENDOR_PATH: ""})   # real DMI files can be blank
    fact = detect(site, s.probes, now=NOW).facts["virtualisation"]
    assert fact.value == {"kind": "bare-metal"}
    assert DMI_PRODUCT_PATH in fact.source


def test_a_host_that_said_nothing_about_virtualisation_is_never_called_bare_metal(site):
    """No probe, no DMI file: the kind is absent and the written file says nothing about metal, so
    nobody can mistake a host nothing was learned about for one that said it was physical."""
    s = probed(commands={tuple(VIRT_ARGV): NO_BINARY},
               files={DMI_PRODUCT_PATH: DENIED, DMI_VENDOR_PATH: DENIED})
    d = detect(site, s.probes, now=NOW)
    assert "virtualisation" not in d.facts and "virtualisation" in d.missing()
    assert "bare-metal" not in write(site.dir, d).read_text(encoding="utf-8")


def dmi_only(product, vendor):
    """A host with no systemd-detect-virt whose two DMI files hold `product` and `vendor`."""
    return probed(commands={tuple(VIRT_ARGV): NO_BINARY},
                  files={DMI_PRODUCT_PATH: product, DMI_VENDOR_PATH: vendor}).probes


def test_a_physical_laptop_model_in_dmi_reads_bare_metal_and_keeps_its_product(site):
    """The real case: a physical laptop's own model is in product_name, its maker in sys_vendor;
    neither names a hypervisor, so it is bare-metal, with the first value written down kept."""
    fact = detect(site, dmi_only("OMEN by HP Laptop 16-c0xxx\n", "HP\n"),
                  now=NOW).facts["virtualisation"]
    assert fact.value == {"kind": "bare-metal", "product": "OMEN by HP Laptop 16-c0xxx"}
    assert DMI_PRODUCT_PATH in fact.source and DMI_VENDOR_PATH in fact.source


def test_a_physical_surface_is_not_called_virtual_for_saying_microsoft(site):
    """Hyper-V's vendor is Microsoft too, so "Microsoft" alone proves nothing."""
    fact = detect(site, dmi_only("Surface Laptop", "Microsoft Corporation"),
                  now=NOW).facts["virtualisation"]
    assert fact.value == {"kind": "bare-metal", "product": "Surface Laptop"}


def test_a_physical_pixelbook_is_not_called_virtual_for_saying_google(site):
    """Google Compute Engine's vendor is Google too, so "Google" alone proves nothing."""
    fact = detect(site, dmi_only("Pixelbook", "Google"), now=NOW).facts["virtualisation"]
    assert fact.value == {"kind": "bare-metal", "product": "Pixelbook"}


@pytest.mark.parametrize("product, vendor", [
    ("KVM", "Red Hat"),
    ("Standard PC (Q35 + ICH9, 2009)", "QEMU"),
    ("VMware Virtual Platform", "VMware, Inc."),
    ("VirtualBox", "innotek GmbH"),
    ("Virtual Machine", "Microsoft Corporation"),
    ("Hyper-V UEFI Release v4.1", "Microsoft Corporation"),
    ("HVM domU", "Xen"),
    ("Bochs", "Bochs"),
    ("Parallels Virtual Platform", "Parallels Software International Inc."),
    ("kvm", ""),
    ("m5.large", "Amazon EC2"),
    ("Google Compute Engine", "Google"),
    ("OpenStack Nova", "OpenStack Foundation"),
    ("BHYVE", "FreeBSD"),
    ("RHEV Hypervisor", "Red Hat"),
])
def test_each_hypervisor_name_in_dmi_reads_virtual(site, product, vendor):
    fact = detect(site, dmi_only(product, vendor), now=NOW).facts["virtualisation"]
    assert fact.value["kind"] == "virtual"
    assert fact.value["product"] in (product, vendor)


def test_a_hypervisor_named_only_in_sys_vendor_still_reads_virtual(site):
    """Every value read is checked, not only the first: the vendor alone can prove it."""
    fact = detect(site, dmi_only("Standard PC (i440FX + PIIX, 1996)", "QEMU"),
                  now=NOW).facts["virtualisation"]
    assert fact.value == {"kind": "virtual", "product": "QEMU"}
    assert fact.source == f"file:{DMI_VENDOR_PATH}"


def test_privilege_lists_exactly_the_binaries_the_host_capped(site):
    """Root, or getcap's own list of the binaries with `cap_net_raw` effective and permitted, read
    through tools.has_raw_caps — the repo's one reader of getcap, still the only one."""
    fact = detect(site, probed().probes, now=NOW).facts["privilege"]
    assert fact.source == "probe:getcap"
    assert fact.value["route"] == "caps"
    assert sorted(fact.value["binaries"]) == sorted(CAPPED)     # neither more nor fewer


def test_the_root_route_needs_no_capability_at_all(site, monkeypatch):
    plant_tools(monkeypatch, euid=0)
    assert detect(site, probed().probes, now=NOW).facts["privilege"].value == {"route": "root"}


def test_a_host_with_nothing_capped_has_no_privilege_route(site, monkeypatch):
    plant_tools(monkeypatch, privileged=())
    assert detect(site, probed().probes, now=NOW).facts["privilege"].value == {"route": "none"}


def test_interfaces_are_the_same_pairs_parse_ip_addr_reads(site):
    """One parser of `ip addr` output in this repo, not three (review §2): the fact *is* what
    `parsers.parse_ip_addr` says about the text, and the probe runs the argv discover.py runs."""
    s = probed()
    fact = detect(site, s.probes, now=NOW).facts["interfaces"]
    assert s.runs.count(IP_ARGV) == 1                    # that argv, once, and no shell in front
    assert fact.source == "probe:ip -4 -o addr show"
    parsed = parsers.parse_ip_addr(IP_OUT)               # the reuse, asserted rather than assumed
    assert {e["addr"]: (e["iface"], e["prefix"]) for e in fact.value["addresses"]} == {
        addr: (iface, str(net)) for addr, (iface, net) in parsed.items()}
    assert {e["addr"] for e in fact.value["addresses"]} == {"192.0.2.10", "198.51.100.10"}


def test_the_on_subnet_answer_names_the_scope_it_was_asked_about(tmp_path):
    """A suggestion, not a claim (constraint 4): the same two addresses are off one site's scope and
    on another's, because the answer is computed against that site's own `scope.allow`."""
    s = probed()
    away = site_at(tmp_path / "away", "203.0.113.0/24")   # TEST-NET-3: neither address is on it
    assert detect(away, s.probes, now=NOW).facts["interfaces"].value["on_target_subnet"] is False
    onsite = site_at(tmp_path / "onsite", "192.0.2.0/24")  # TEST-NET-1: eth0 sits on it
    assert detect(onsite, s.probes, now=NOW).facts["interfaces"].value["on_target_subnet"] is True


def test_dns_is_the_resolver_file_and_names_it_as_its_source(site):
    fact = detect(site, probed().probes, now=NOW).facts["dns"]
    assert fact.source == f"file:{RESOLV_PATH}"
    assert fact.value["nameservers"] == ["192.0.2.53", "198.51.100.53"]
    assert fact.value["search"] == ["lab.example"]


def test_an_unreadable_resolv_conf_says_nothing_about_dns(site):
    d = detect(site, probed(files={RESOLV_PATH: DENIED}).probes, now=NOW)
    assert "dns" not in d.facts and "dns" in d.missing()


def test_a_realm_in_krb5_is_a_hint_with_the_file_behind_it(site):
    """A hint, not a finding: the kind says an AD domain is plausible and cites the one file that
    said so. Whether the realm is worth a query is the client's call (see the test below)."""
    fact = detect(site, probed().probes, now=NOW).facts["directory"]
    assert fact.value["hint"] == "ad"
    assert KRB5_PATH in fact.value["basis"]              # the file, and where the realm was read
    assert KRB5_PATH in fact.source                      # and the same file behind the fact itself


def test_a_host_with_no_realm_says_unknown_and_sends_no_query(site):
    """No DNS and no SRV lookup in v0: an SRV query goes to the client's own resolver, and whether
    that sits inside a client's default rules of engagement is undecided — so the kind says it was
    not probed rather than sending a packet nobody asked for."""
    no_realm = probed(files={KRB5_PATH: "[libdefaults]\n    ticket_lifetime = 9h\n"})
    fact = detect(site, no_realm.probes, now=NOW).facts["directory"]
    assert fact.value == {"hint": "unknown", "basis": "not probed"}


def test_outbound_records_that_v0_sent_nothing(site):
    """The one kind v0 answers without looking: a route nobody probed is stated as such, and only
    Task 8's `--probe` may fill it in."""
    fact = detect(site, probed().probes, now=NOW).facts["outbound"]
    assert fact.value == {"route": "unknown", "basis": "not probed without --probe"}


def test_timesync_is_the_one_line_timedatectl_answers_with(site):
    fact = detect(site, probed().probes, now=NOW).facts["timesync"]
    assert fact.source == "probe:timedatectl show"
    assert fact.value is True                            # NTPSynchronized=yes
    lost = detect(site, probed(commands={tuple(TIMEDATECTL_ARGV): TIMEDATE_LOST}).probes,
                  now=NOW).facts["timesync"]
    assert lost.value is False                           # a host that knows it is not synchronised


def test_a_host_without_timedatectl_says_nothing_about_time(site):
    d = detect(site, probed(commands={tuple(TIMEDATECTL_ARGV): NO_BINARY}).probes, now=NOW)
    assert "timesync" not in d.facts and "timesync" in d.missing()


def test_capacity_is_the_memory_and_the_free_space_the_host_reported(site):
    fact = detect(site, probed().probes, now=NOW).facts["capacity"]
    assert fact.value["mem_total_kb"] == MEM_TOTAL_KB    # the file's own kB, not converted
    assert isinstance(fact.value["cpu"], int) and fact.value["cpu"] >= 1
    assert fact.value["free_bytes_runs_dir"] == DISK.free
    assert MEMINFO_PATH in fact.source and "shutil.disk_usage" in fact.source


def test_a_host_that_will_not_say_its_memory_says_nothing_about_capacity(site):
    d = detect(site, probed(files={MEMINFO_PATH: DENIED}).probes, now=NOW)
    assert "capacity" not in d.facts and "capacity" in d.missing()   # no half a fact either


def test_the_tools_fact_is_the_probing_inventory_and_says_so(site, host_tools):
    fact = detect(site, probed().probes, now=NOW).facts["tools"]
    assert fact.value == TOOLS_VALUE                     # every name, its version or None
    assert fact.source == "probe:tools.inventory"
    assert set(host_tools) == {True}                     # probed, so a version is the binary's own
                                                         # words — never the cheap inventory a page
                                                         # view reads, which has no versions at all


def test_a_detection_handed_an_inventory_starts_no_second_probe(site, host_tools):
    """One run reads this host twice — the doctor's gate and the descriptor it rewrites on the way to
    that gate (`scanengine/cli.py`: `cmd_run`, `_redetect_env`) — and a probing inventory is every
    found tool's version argv, each capped at ten seconds (`scanengine/tools.py:144-159`). A detection
    handed the inventory the caller already has records it and asks for none: `seen` stays empty, which
    is the whole point of the argument, and the fact says where its answer came from all the same."""
    handed = {"nmap": tools.ToolInfo("nmap", "/usr/bin/nmap", True, "7.95"),
              "nxc": tools.ToolInfo("nxc", None, False)}
    d = detect(site, probed().probes, now=NOW, tools_infos=handed)
    assert host_tools == []                                   # not one inventory asked for
    assert d.facts["tools"].value == {"nmap": "7.95", "nxc": None}
    assert d.facts["tools"].source == "probe:tools.inventory"
    assert "tools" not in d.missing()


def test_the_kb_fact_names_the_feeds_that_store_holds(tmp_path, monkeypatch, site):
    """The store the vulns step actually reads: `kb_path()` honours `SCAN_VULNKB`, and the value is
    `kb_as_of`'s own fold of its meta rows plus the path it came from — the four feeds matched by
    prefix, because the rows are named `nvd-*` and `oval-{release}-{kind}`."""
    path = kb_store(tmp_path / "kb.sqlite", (("nvd-2025", "2026-11-12"),
                                             ("nvd-modified", "2026-11-13"),
                                             ("oval-noble-cve", "2026-11-11"),
                                             ("kev", "2026-11-10")))
    monkeypatch.setenv("SCAN_VULNKB", str(path))
    store = VulnStore.open_readonly(path)
    try:
        expected = kb_as_of(store)
    finally:
        store.close()
    fact = detect(site, probed().probes, now=NOW).facts["kb"]
    assert fact.value == {**expected, "path": str(path)}
    assert fact.value["nvd"] == "2026-11-13"              # the newest of the store's `nvd-*` rows
    assert fact.value["oval"] == {"noble-cve": "2026-11-11"}
    assert fact.value["epss"] is None                     # a feed the store lacks, not a guess
    assert str(path) in fact.source                       # 2a: every item cites what it came from


def test_a_kb_that_is_not_there_says_so_and_says_where_it_looked(tmp_path, monkeypatch, site):
    """`tests/conftest.py` points every test's `SCAN_VULNKB` at a path that does not exist, the state
    most of these tests run in: the kind says the store is absent, and names where it looked."""
    absent = tmp_path / "no-store.sqlite"
    monkeypatch.setenv("SCAN_VULNKB", str(absent))
    fact = detect(site, probed().probes, now=NOW).facts["kb"]
    assert fact.value == {"absent": True}
    assert str(absent) in fact.source


# --- the file -----------------------------------------------------------------

def test_write_then_load_gives_the_same_descriptor_back(site):
    d = detect(site, probed().probes, now=NOW)
    assert write(site.dir, d) == site.dir / "env.json"
    assert load(site.dir) == d
    assert not (site.dir / f"{ENV_FILE}.tmp").exists()   # written aside, then replaced


def test_a_site_with_no_descriptor_loads_as_none(site):
    assert load(site.dir) is None


def test_the_written_file_records_the_version_the_site_and_the_instant(site):
    raw = json.loads(write(site.dir, detect(site, probed().probes, now=NOW))
                     .read_text(encoding="utf-8"))
    assert raw["version"] == DESCRIPTOR_VERSION
    assert raw["site"] == SITE
    assert datetime.fromisoformat(raw["detected_at"]) == NOW   # offset-aware, or the age is a guess


def test_a_second_write_replaces_the_file_and_leaves_no_temporary_behind(site):
    write(site.dir, descriptor("2026-11-14T09:00:00+01:00"))
    newer = descriptor(NOW.isoformat(), facts={})
    write(site.dir, newer)
    assert load(site.dir) == newer
    assert sorted(p.name for p in site.dir.iterdir()) == ["env.json", "scope.allow", "scope.deny",
                                                          "scope.fragile", "site.yml"]


def test_a_file_holding_a_kind_or_a_key_this_version_does_not_know_still_loads(site):
    """Forward-compatible the way run.json is (scanengine/run.py:59-64): a kind or a key from a newer
    version is ignored, and everything this version does understand survives."""
    d = detect(site, probed().probes, now=NOW)
    write(site.dir, d)
    raw = json.loads((site.dir / ENV_FILE).read_text(encoding="utf-8"))
    raw["future_field"] = {"a": 1}                                    # a newer descriptor field
    raw["facts"]["future_kind"] = {"kind": "future_kind", "value": 1,
                                   "source": "probe:whatever", "confirmed": True}
    raw["facts"]["os"]["note"] = "written by a newer version"         # a newer Fact key
    (site.dir / ENV_FILE).write_text(json.dumps(raw), encoding="utf-8")
    got = load(site.dir)
    assert got == d and {"os", "init"} <= set(got.facts) and "future_kind" not in got.facts


# --- a file that will not read -------------------------------------------------

# Every shape a half-written `env.json` takes in real life: a write killed mid-way (`{`, a truncated
# document), an editor's stub, a file that holds something else entirely, a fact missing the two keys
# every fact must carry. None of them may raise: a run re-reads this file for the operator, and a
# traceback here is a refusal two lines before the gate (`scanengine/cli.py`: `_redetect_env`).
CORRUPT = ("{",
           '{"detected_at": "2026-11-15T09:00:00+01:00", "facts": {"os"',
           '{"facts": {}}',                       # a stub with no instant to count its age from
           '[]',
           '"lab"',
           '{"version": 1, "site": "lab", "detected_at": "yesterday", "facts": {}}',
           '{"version": 1, "site": "lab", "detected_at": "2026-11-15T09:00:00+01:00",'
           ' "facts": {"os": {"confirmed": false}}}')


@pytest.mark.parametrize("text", CORRUPT)
def test_a_corrupt_env_json_loads_as_none_and_never_raises(site, text):
    (site.dir / ENV_FILE).write_text(text, encoding="utf-8")
    assert load(site.dir) is None


def test_a_folder_where_the_descriptor_should_be_loads_as_none(site):
    """`env.json` named for a folder — a botched copy — is the same silence as no file, not an
    `IsADirectoryError` on whoever asked."""
    (site.dir / ENV_FILE).mkdir()
    assert load(site.dir) is None


def test_a_partial_file_loads_with_the_defaults_its_own_folder_gives(site):
    """A file that reads and names too little is the file's silence about those keys, not a file that
    cannot be read: the version is this one, the site is the folder the file was found in, the
    operator is `unknown`, and no facts is a descriptor whose every kind is missing (`missing()`)."""
    (site.dir / ENV_FILE).write_text(
        json.dumps({"detected_at": "2026-11-15T09:00:00+01:00", "facts": {}, "site": None}),
        encoding="utf-8")
    got = load(site.dir)
    assert got is not None
    assert (got.version, got.site, got.operator) == (DESCRIPTOR_VERSION, SITE, "unknown")
    assert got.missing() == list(KINDS) and got.unconfirmed() == []


# --- age ----------------------------------------------------------------------

def test_age_hours_counts_the_hours_that_really_pass_over_a_clock_change():
    """Europe/Berlin, the night of 2026-10-25: the clocks went back at 03:00, so local noon to local
    noon is 25 hours. 24 would be a wall-clock subtraction, which under-reports a stale descriptor."""
    assert AUTUMN_NOON.utcoffset() == timedelta(hours=1)
    assert age_hours(descriptor("2026-10-24T12:00:00+02:00"), AUTUMN_NOON) == 25.0


def test_age_hours_of_a_clock_that_moved_forward_is_no_hour_at_all():
    """The other side of it: 2026-03-29, 02:30 +01:00 and 03:30 +02:00 are one instant, so nothing
    has aged even though the wall clock moved on by an hour."""
    assert SPRING_MORNING.utcoffset() == timedelta(hours=2)
    assert age_hours(descriptor("2026-03-29T02:30:00+01:00"), SPRING_MORNING) == 0.0


def test_age_hours_of_a_descriptor_detected_an_hour_ago_is_one():
    assert age_hours(descriptor("2026-11-15T08:00:00+01:00"), NOW) == 1.0


def test_age_hours_of_a_descriptor_detected_now_is_zero():
    assert age_hours(descriptor(NOW.isoformat()), NOW) == 0.0


# --- confirming ---------------------------------------------------------------

def test_confirm_puts_the_operators_word_on_the_fact_and_on_disk(site):
    write(site.dir, detect(site, probed().probes, now=NOW))
    got = confirm(site.dir, "os", OPERATOR, NOW)
    fact = got.facts["os"]
    assert fact.confirmed is True
    assert fact.confirmed_by == OPERATOR
    assert datetime.fromisoformat(fact.confirmed_at) == NOW
    assert "os" not in got.unconfirmed() and "init" in got.unconfirmed()   # only the one kind
    assert got.facts["init"].confirmed is False
    assert load(site.dir) == got                                  # the file says the same
    assert not (site.dir / f"{ENV_FILE}.tmp").exists()


def test_an_unknown_kind_is_refused_by_name_and_changes_nothing(site):
    d = detect(site, probed().probes, now=NOW)
    write(site.dir, d)
    with pytest.raises(ValueError, match="made-up") as exc:
        confirm(site.dir, "made-up", OPERATOR, NOW)
    assert "made-up" in str(exc.value)
    assert load(site.dir) == d                             # a refused confirmation wrote nothing


def test_a_kind_with_no_fact_behind_it_is_refused_the_same_way(site):
    """This host has no `timedatectl`, so its `timesync` kind has no fact to put a word on: a
    confirmation of a kind nobody probed would be exactly the guess this module never makes."""
    write(site.dir, detect(site, probed(commands={tuple(TIMEDATECTL_ARGV): NO_BINARY}).probes,
                           now=NOW))
    with pytest.raises(ValueError, match="timesync"):
        confirm(site.dir, "timesync", OPERATOR, NOW)
