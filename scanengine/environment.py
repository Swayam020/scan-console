"""`sites/<site>/env.json` (spec §8d step 2a): what the scanning host actually is, one fact per kind.

`scan doctor --detect` writes it and the stages read it, so nothing has to assume a laptop: the run
page and the report repeat what it says, and what it says is missing. That is the whole reason a
fact is a record and not a bare value — each one names the file it was read from or the command it
came out of, so every item shown can be checked by the person reading it.

Two rules hold the module together. A probe that failed yields **no fact**: no placeholder, no
"unknown" invented to fill the gap, and so no key at all in the file for a kind this host said
nothing about — a gap is `missing()`'s job, and Task 7's doctor is what names it. And the only I/O
about the host is the injected `Probes`, so a detection can be replayed, tested on a host that has
none of these files, and never reads a client's host name into the product. Two reads are outside
that seam because they are not host facts: the site's own scope files, through `site.scope()`, which
say whether the scanner's addresses are on this site's subnet, and the knowledge base the vulns step
reads, through `vulns.kb_path()`.

All twelve kinds are probed. Two of them answer without asking the host anything (`directory` and
`outbound` state that v0 sends no query of anyone's), and the rest read a file or run one argv.
`interfaces` reuses `parsers.parse_ip_addr` rather than re-parsing `ip addr` output a third time,
`privilege` reuses `tools.has_raw_caps` rather than running a second `getcap`, and `tools` is
`tools.inventory(probe=True)`'s own answer — the inventory a caller has already taken may be handed to
`detect` instead, which is how one run probes this host once for both its gate and its descriptor
(`scanengine/cli.py`: `cmd_run`). A descriptor with ten gaps still writes, loads and ages like any
other."""
import json
import os
import re
import shutil
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from dataclasses import fields as dataclass_fields
from datetime import datetime
from pathlib import Path

from scanengine import parsers, tools
from scanengine.site import Site
from scanengine.vulns import kb_as_of, kb_path
from scanengine.vulnkb.store import VulnStore

ENV_FILE = "env.json"
DESCRIPTOR_VERSION = 1
# spec §8d 2a :468-472, in the order the spec lists them; `missing()` reports them in this order too
KINDS = ("virtualisation", "os", "init", "privilege", "interfaces", "dns", "directory",
         "timesync", "outbound", "capacity", "tools", "kb")

OS_RELEASE = "/etc/os-release"                       # the distro's own words about itself
OS_KEYS = ("ID", "VERSION_ID", "PRETTY_NAME")        # the three of its keys the fact copies
INIT_ARGV = ["ps", "-p", "1", "-o", "comm="]         # PID 1's name, argv and no shell in front
NO_OPERATOR = "unknown"   # a detection with no user to name still has to serialise a str operator
# Task 3's probe set. UNVERIFIED on a client host (plan's Open for the reviewer 1 and 2):
# systemd-detect-virt, timedatectl and getcap beyond tools.py:96 — every one of them degrades to
# "no fact", and the doctor (Task 7) turns a missing kind into a named, non-blocking gap.
VIRT_ARGV = ["systemd-detect-virt"]                  # the first thing the host is asked
DMI_PRODUCT = "/sys/class/dmi/id/product_name"       # what a hypervisor leaves in its DMI
DMI_VENDOR = "/sys/class/dmi/id/sys_vendor"          # and the other file it may have said
DMI_FILES = (DMI_PRODUCT, DMI_VENDOR)
# what a hypervisor or cloud writes in those files (case-insensitive substring); never "Microsoft",
# which a physical Surface says too: Hyper-V is told apart by its product, "Virtual Machine". Clouds
# by their full names only: never bare "google" (a physical Chromebook/Pixelbook's sys_vendor),
# never bare "amazon", never "red hat" (a vendor of physical-server software too)
HYPERVISORS = ("kvm", "qemu", "vmware", "virtualbox", "hyper-v", "virtual machine", "xen", "bochs",
               "parallels", "amazon ec2", "google compute engine", "openstack", "bhyve", "rhev")
NOT_VIRT = ("", "none")                              # detect-virt's answer for "I cannot place this"
IP_ARGV = ["ip", "-4", "-o", "addr", "show"]         # stages/discover.py:20-21 runs this same argv
RESOLV_CONF = "/etc/resolv.conf"
KRB5_CONF = "/etc/krb5.conf"
TIMEDATECTL_ARGV = ["timedatectl", "show"]
MEMINFO = "/proc/meminfo"
NO_PROBE = "none"                 # a kind v0 never asks about has no file or command to cite


@dataclass(frozen=True)
class Fact:
    """One thing learned about the host at one moment, and what vouches for it. `source` is the file
    or the command; `confirmed` and the two fields beside it are for the operator who has since read
    it and said yes (`confirm`), which a stage may treat differently from a raw probe. Frozen: a fact
    records a moment, so a status is a new fact, never an edit to this one."""
    kind: str
    value: object
    source: str
    confirmed: bool = False
    confirmed_by: str | None = None
    confirmed_at: str | None = None


@dataclass(frozen=True)
class Probes:
    """The module's only I/O: read a file, run an argv, read the environment. Anything that raises —
    no such file, no such binary, no permission — means that kind said nothing."""
    read_file: Callable[[str], str]
    run_argv: Callable[[list[str]], str]
    environ: Mapping[str, str]


@dataclass(frozen=True)
class Descriptor:
    version: int
    site: str
    detected_at: str          # offset-aware ISO; `age_hours` is only honest against a real instant
    operator: str             # who ran the detection; NO_OPERATOR when the host named nobody
    facts: dict[str, Fact]    # {kind: fact}, and a kind the host said nothing about has no key

    def missing(self) -> list[str]:
        """The kinds the spec lists that this host gave no fact for, in KINDS' order — what the run
        page and the report say the descriptor does not know."""
        return [kind for kind in KINDS if kind not in self.facts]

    def unconfirmed(self) -> list[str]:
        """Kinds with a fact nobody has put a word on: what `scan doctor --confirm` still has to
        do."""
        return [kind for kind, fact in self.facts.items() if not fact.confirmed]


def _stamp(when: datetime) -> str:
    """The ISO stamp a descriptor or a confirmation carries; offset-aware, or every age from it is a
    guess."""
    return when.isoformat(timespec="seconds")


def _os_release(text: str) -> dict | None:
    """`ID`, `VERSION_ID` and `PRETTY_NAME` out of an os-release, quoting stripped, the other keys
    (a codename, a `NAME=`) left out; None when the file did not say all three, because half a file
    is not a fact about the OS."""
    got = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in OS_KEYS:
            got[key.strip()] = value.strip().strip('"').strip("'")
    if any(not got.get(key) for key in OS_KEYS):
        return None
    return {"id": got["ID"], "version_id": got["VERSION_ID"], "pretty_name": got["PRETTY_NAME"]}


def _read(probes: Probes, path: str) -> str | None:
    """A planted file, or None for "this host would not say": the seam's anything-that-raises is one
    source's answer, so a probe degrades one source at a time and not one kind at a time."""
    try:
        return probes.read_file(path)
    except Exception:  # broad: a seam read that raises is one source's answer, never a crash
        return None


def _run(probes: Probes, argv: list[str]) -> str | None:
    """One fixed local argv, or None for "no such binary", "no permission", same doctrine."""
    try:
        return probes.run_argv(list(argv))
    except Exception:  # broad: a seam argv that raises is no such binary, never a crash
        return None


def _os_fact(probes: Probes, site: Site) -> Fact | None:
    """The distro, from the one file that records it; unreadable or half-empty, no fact."""
    value = _os_release(_read(probes, OS_RELEASE) or "")
    return None if value is None else Fact(kind="os", value=value, source=f"file:{OS_RELEASE}")


def _init_fact(probes: Probes, site: Site) -> Fact | None:
    """PID 1's name, from `ps` rather than from a path that may not be there; a name that came back
    blank is no answer."""
    comm = (_run(probes, INIT_ARGV) or "").strip()
    return None if not comm else Fact(kind="init", value=comm,
                                      source=f"probe:{' '.join(INIT_ARGV)}")


def _virtualisation_fact(probes: Probes, site: Site) -> Fact | None:
    """Virtual when `systemd-detect-virt` said so, or when a DMI value read (product name or vendor)
    names a hypervisor in HYPERVISORS (product = that value). DMI files that read with values but
    name no hypervisor are **bare-metal**, keeping the first non-empty value as the product (a
    physical laptop's own model stands there); files that read and were all empty are bare-metal
    too. A host that answered nothing at all is absent, never "physical", because that is a claim
    nobody made (E3 keeps the product out of the report)."""
    answer = (_run(probes, VIRT_ARGV) or "").strip()
    if answer.lower() not in NOT_VIRT:
        return Fact(kind="virtualisation", value={"kind": "virtual", "product": answer},
                    source=f"probe:{' '.join(VIRT_ARGV)}")
    read, said = [], []
    for path in DMI_FILES:
        text = _read(probes, path)
        if text is None:
            continue                        # not there, not readable: this file said nothing
        read.append(path)
        if text.strip():
            said.append((path, text.strip()))
    for path, product in said:              # any value that names a hypervisor proves it
        if any(name in product.lower() for name in HYPERVISORS):
            return Fact(kind="virtualisation", value={"kind": "virtual", "product": product},
                        source=f"file:{path}")
    if read:       # files that read and named no hypervisor: what those two add up to
        value = {"kind": "bare-metal"}
        if said:
            value["product"] = said[0][1]   # the first value written down, a physical model
        return Fact(kind="virtualisation", value=value,
                    source=", ".join(f"file:{path}" for path in read))
    return None


def _privilege_fact(probes: Probes, site: Site) -> Fact | None:
    """The raw-socket route: root needs no capability (the fact cites geteuid, which is what proved
    it), and otherwise getcap's own list of the raw-socket tools carrying cap_net_raw effective AND
    permitted, read through `tools.has_raw_caps` (scanengine/tools.py:89-99) — the repo's one reader
    of getcap, so no second getcap runs here and no capability is ever parsed a second time. Nothing
    capped is the answer getcap gave, so it cites getcap too."""
    if os.geteuid() == 0:
        return Fact(kind="privilege", value={"route": "root"}, source="probe:geteuid")
    binaries = []
    for path in (tools.find(name) for name in tools.BINARIES if name in tools.RAW_TOOLS):
        if path and path not in binaries and tools.has_raw_caps(path):
            binaries.append(path)
    value = {"route": "caps", "binaries": binaries} if binaries else {"route": "none"}
    return Fact(kind="privilege", value=value, source="probe:getcap")


def _interfaces_fact(probes: Probes, site: Site) -> Fact | None:
    """This host's addresses and the subnets they sit on — `parsers.parse_ip_addr`'s own reading of
    the argv `discover` reads (one parser of `ip addr` output in this repo, review §2), so the fact
    cannot disagree with what the discover stage excluded. `on_target_subnet` is a suggestion
    (constraint 4): this site's scope asked of these addresses, nothing more."""
    out = _run(probes, IP_ARGV)
    if out is None:
        return None
    addresses = [{"iface": iface, "addr": addr, "prefix": str(net)}
                 for addr, (iface, net) in parsers.parse_ip_addr(out).items()]
    scope = site.scope()
    value = {"addresses": addresses,
             "on_target_subnet": any(scope.allows(a["addr"]) for a in addresses)}
    return Fact(kind="interfaces", value=value, source=f"probe:{' '.join(IP_ARGV)}")


def _dns_fact(probes: Probes, site: Site) -> Fact | None:
    """The resolvers and search domains the host's own resolver file names, in the order it names
    them; an unreadable file says nothing, and so does one that lists neither."""
    text = _read(probes, RESOLV_CONF)
    if text is None:
        return None
    nameservers, search = [], []
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split(";", 1)[0].split()
        if len(fields) > 1 and fields[0] == "nameserver":
            nameservers.append(fields[1])
        elif len(fields) > 1 and fields[0] in ("search", "domain"):
            search.extend(fields[1:])
    if not nameservers and not search:
        return None
    return Fact(kind="dns", value={"nameservers": nameservers, "search": search},
                source=f"file:{RESOLV_CONF}")


_REALM_RE = re.compile(r"^\s*default_realm\s*=\s*(\S+)", re.MULTILINE)
_REALM_BLOCK_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*\{")


def _krb5_realm(text: str) -> str | None:
    """The realm a krb5.conf names: `default_realm` first, else the first entry of `[realms]`."""
    match = _REALM_RE.search(text)
    if match:
        return match.group(1)
    in_realms = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_realms = stripped.lower().startswith("[realms]")
        elif in_realms:
            block = _REALM_BLOCK_RE.match(line)
            if block:
                return block.group(1)
    return None


def _directory_fact(probes: Probes, site: Site) -> Fact | None:
    """A hint, never a finding: a realm in the host's krb5.conf makes an AD domain plausible, and the
    basis names the one file that said so. **No DNS and no SRV probe in v0** — an SRV query goes to
    the client's own resolver, and whether that sits inside a client's default rules of engagement is
    undecided — so a host with no realm (no file, or a file with no realm in it) is told as it is:
    not probed."""
    text = _read(probes, KRB5_CONF)
    realm = _krb5_realm(text) if text is not None else None
    if realm:
        return Fact(kind="directory",
                    value={"hint": "ad", "basis": f"file:{KRB5_CONF} REALM={realm}"},
                    source=f"file:{KRB5_CONF}")
    return Fact(kind="directory", value={"hint": "unknown", "basis": "not probed"},
                source=f"file:{KRB5_CONF}" if text is not None else f"{NO_PROBE}:no query sent")


def _timesync_fact(probes: Probes, site: Site) -> Fact | None:
    """Whether the clock is synchronised, which is the one line `timedatectl show` answers with; a
    host with no timedatectl, or one that did not answer that line, has no timesync fact."""
    out = _run(probes, TIMEDATECTL_ARGV)
    if out is None:
        return None
    for line in out.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "NTPSynchronized":
            return Fact(kind="timesync", value=value.strip().lower() == "yes",
                        source=f"probe:{' '.join(TIMEDATECTL_ARGV)}")
    return None


def _outbound_fact(probes: Probes, site: Site) -> Fact | None:
    """The one kind v0 answers without looking: a route nobody probed is stated as such, and only an
    explicit `--probe` (Task 8) may fill it in, because anything else is a packet to someone else."""
    return Fact(kind="outbound",
                value={"route": "unknown", "basis": "not probed without --probe"},
                source=f"{NO_PROBE}:no probe without --probe")


def _site_runs_dir(site: Site) -> Path:
    """Where this site's runs would go — the tree whose free bytes the fact reports. `cli.runs_dir()`
    is the one answer (the console and the engine both take it), imported at call time because the
    CLI imports the doctor, which imports this module. A site that has never run has no folder yet,
    so the first one that exists above it is the filesystem that would hold it."""
    from scanengine.cli import runs_dir
    path = runs_dir() / site.name
    while not path.exists() and path.parent != path:
        path = path.parent
    return path


def _capacity_fact(probes: Probes, site: Site) -> Fact | None:
    """Cores, the host's own kB of memory, and the free bytes where a run would be written. No half a
    fact: an unreadable /proc/meminfo, a file with no MemTotal or a host that will not count its
    cores leaves the kind out entirely. `shutil.disk_usage` is a stat, not a probe of anything's."""
    text = _read(probes, MEMINFO)
    total, cpus = None, os.cpu_count()
    for line in (text or "").splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() == "MemTotal":
            fields = value.split()
            try:
                total = int(fields[0])
            except (IndexError, ValueError):
                total = None
            break
    if text is None or total is None or cpus is None:
        return None
    free = shutil.disk_usage(_site_runs_dir(site)).free
    value = {"cpu": cpus, "mem_total_kb": total,     # the file's own kB, not converted to bytes
             "free_bytes_runs_dir": free}
    return Fact(kind="capacity", value=value,
                source=f"file:{MEMINFO},probe:shutil.disk_usage")


def _tools_fact(infos: dict) -> Fact:
    """The tools this host has and the versions each one reported about itself — a probing inventory
    (`tools.inventory(probe=True)`, scanengine/tools.py:144-159), never the cheap one a page view
    reads, which has no versions at all — whether the caller probed it or `detect` did. One pass:
    `privilege` asks getcap, not this."""
    return Fact(kind="tools", value={name: info.version for name, info in infos.items()},
                source="probe:tools.inventory")


def _kb_fact(probes: Probes, site: Site) -> Fact | None:
    """The knowledge base the vulns step actually reads: `kb_path()` honours `SCAN_VULNKB` first, and
    `kb_as_of` is the repo's own fold of that store's meta rows into feed dates (NVD's newest of its
    `nvd-*` rows, one OVAL date per release-kind, KEV, EPSS). The store's path rides along in the
    value, because a feed date means nothing without saying which store it came from; no store file
    is `{"absent": true}`, which is the state a fresh install is in."""
    path = kb_path()
    if not path.is_file():
        return Fact(kind="kb", value={"absent": True}, source=f"file:{path}")
    store = VulnStore.open_readonly(path)
    try:
        value = dict(kb_as_of(store))
    finally:
        store.close()
    value["path"] = str(path)
    return Fact(kind="kb", value=value, source=f"file:{path}")


# Every kind this version can ask of the seam. A probe takes the seam and the site (`interfaces` needs
# its scope) and answers with a Fact or with None; `detect` treats a None and a raise alike, so a kind
# this host said nothing about has no key at all rather than a placeholder nobody vouched for. The
# tools kind is the one fact that is not in this list: a caller may already have probed this host
# (`detect`'s `tools_infos`), and asking a second time means starting every tool's version argv again.
PROBES = (_virtualisation_fact, _os_fact, _init_fact, _privilege_fact, _interfaces_fact,
          _dns_fact, _directory_fact, _timesync_fact, _outbound_fact, _capacity_fact,
          _kb_fact)


def detect(site: Site, probes: Probes, *, now: datetime,
           tools_infos: dict | None = None) -> Descriptor:
    """Ask this host what it is, and write nothing: `scan doctor` decides when a site's env.json is
    rewritten. A probe that raised is simply a kind that is missing, so a host nothing can be learned
    about yields a descriptor of gaps (the kinds that always answer carry the basis for what they do
    not know) rather than a detection that failed.

    `tools_infos` is a probing inventory the caller has already taken: `scan run` asks this host what
    its tools are for the doctor's gate and hands the same answer here, so one run starts every tool's
    version argv once (`scanengine/cli.py`: `cmd_run`). With nothing handed in, this probes for itself —
    `scan doctor --detect` holds no inventory — and an inventory that cannot be taken is the tools kind
    missing, the same answer any other probe's failure gets."""
    facts = {}
    for ask in PROBES:
        try:
            fact = ask(probes, site)
        except Exception:               # a probe that fell over is a kind that is missing; the; broad: a probe that fell over is a missing kind, never a raise
            fact = None                 # detection never raises, because the gap is the finding
        if fact is not None:
            facts[fact.kind] = fact
    try:
        facts["tools"] = _tools_fact(tools.inventory(probe=True)
                                     if tools_infos is None else tools_infos)
    except Exception:                   # the one kind read outside the seam: same rule, same gap; broad: the one kind outside the seam: same rule, same gap
        pass
    return Descriptor(version=DESCRIPTOR_VERSION, site=site.name, detected_at=_stamp(now),
                      operator=probes.environ.get("USER") or NO_OPERATOR, facts=facts)


def write(site_dir: Path, d: Descriptor) -> Path:
    """The descriptor as `sites/<name>/env.json`, written aside and then replaced like run.json
    (scanengine/run.py:59-62), so no reader ever sees half a rewrite."""
    tmp = Path(site_dir) / f"{ENV_FILE}.tmp"
    tmp.write_text(json.dumps(asdict(d), indent=1), encoding="utf-8")
    final = Path(site_dir) / ENV_FILE
    os.replace(tmp, final)
    return final


_FACT_KEYS = frozenset(f.name for f in dataclass_fields(Fact))
_KEYS = frozenset(f.name for f in dataclass_fields(Descriptor)) - {"facts"}


def _fact(kind: str, raw: dict) -> Fact:
    """One fact from the file. A key from a newer version is ignored the way run.py:64-69 ignores an
    unknown run.json key, and the key the fact is filed under is its kind."""
    known = {k: v for k, v in raw.items() if k in _FACT_KEYS}
    known["kind"] = kind
    return Fact(**known)


def load(site_dir: Path) -> Descriptor | None:
    """The site's descriptor, or None when there is nothing to read: no file, a file that is not
    JSON, a top level that is not a mapping, a folder, no permission. **It never raises**, and a
    corrupt file is answered as a missing one is, because two callers read this file on the
    operator's behalf and neither may be refused by a half-written file an editor left behind: a run
    re-detects this host beside the gate (`scanengine/cli.py`: `_redetect_env`) and `scan doctor`
    prints its one line about a descriptor that is not there (`scanengine/doctor.py`: `NO_ENV`). A
    traceback out of here would break the constraint those two are written to
    ("an annotation, never a refusal").

    A file that reads but names too little still loads, the way `run.py:64-69` ignores an unknown
    run.json key: `version` is this version, `site` is the folder the file was found in, `operator`
    is `NO_OPERATOR`, and no `facts` is a descriptor whose every kind is missing (`missing()`). The
    one field with no honest default is `detected_at`: a descriptor that cannot be aged cannot be
    trusted, and this module's first rule is that a gap is a missing key and never an invented value,
    so a file with no instant to count from — absent, blank, not a string, or one no ISO parser reads
    — is None, the same answer as a truncated one. A kind this version has never heard of is ignored
    with everything else from it, so a file written by a newer engine still reads."""
    path = Path(site_dir) / ENV_FILE
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):                    # unreadable, truncated, or no JSON in it at all
        return None
    if not isinstance(raw, dict):                    # a list, a string, a number: no descriptor here
        return None
    fields = {k: v for k, v in raw.items() if k in _KEYS}
    for key, absent in (("version", DESCRIPTOR_VERSION), ("site", Path(site_dir).name),
                        ("operator", NO_OPERATOR)):
        # absent or written null: both are this file's silence about that, and both are answered
        fields[key] = absent if fields.get(key) is None else fields[key]
    detected = fields.get("detected_at")
    if not isinstance(detected, str) or not detected:
        return None
    try:
        datetime.fromisoformat(detected)
    except ValueError:
        return None
    try:
        fields["facts"] = {kind: _fact(kind, value)
                           for kind, value in (raw.get("facts") or {}).items()
                           if kind in KINDS and isinstance(value, dict)}
        return Descriptor(**fields)
    except TypeError:               # a fact or a field of the wrong shape: the file cannot be read
        return None


def age_hours(d: Descriptor, now: datetime) -> float:
    """The hours between the detection and `now`, counted between the two instants and not between
    the two wall clocks: over the night a clock went back a descriptor really has aged 25 hours, and
    across the morning one went forward it really has not aged at all."""
    return (now - datetime.fromisoformat(d.detected_at)).total_seconds() / 3600


def confirm(site_dir: Path, kind: str, operator: str, now: datetime) -> Descriptor:
    """An operator has read this site's descriptor and vouches for one kind: the file says so, with
    their name and the instant, and the kind leaves `unconfirmed()`.

    Refused, naming the kind: a kind that is no kind, and a kind this site's descriptor has no fact
    for — vouching for something nobody probed would be exactly the guess this module never makes. A
    refusal writes nothing."""
    d = load(site_dir)
    if d is None:
        raise ValueError(f"{Path(site_dir) / ENV_FILE}: no environment descriptor to confirm; run "
                         f"`scan doctor --site {Path(site_dir).name} --detect` first")
    if kind not in KINDS:
        raise ValueError(f"{kind}: no such environment kind (known: {', '.join(KINDS)})")
    if kind not in d.facts:
        raise ValueError(f"{kind}: no {kind} fact to confirm; this site's descriptor records "
                         f"{', '.join(sorted(d.facts)) or 'nothing'}")
    facts = dict(d.facts)
    facts[kind] = replace(facts[kind], confirmed=True, confirmed_by=operator,
                          confirmed_at=_stamp(now))
    out = replace(d, facts=facts)
    write(site_dir, out)
    return out


# GIVEUP-1 (spec §4): is the scanner's link to the first target a wireless one? Three-way, read through
# Probes (a file read each, no process). `None` = not known, never "wired": a VM guest (whatever its
# driver: QEMU/VMware/VirtualBox emulate e1000/e1000e on a Wi-Fi laptop), a virtual device (veth,
# bridge, tun/wg: no `device/`), a paravirtual or tethering driver, or an unreadable file.
PARAVIRTUAL_DRIVERS = frozenset({"virtio_net", "vmxnet3", "hv_netvsc", "xen-netfront"})
TETHER_DRIVERS = frozenset({"cdc_ether", "cdc_ncm", "rndis_host", "ipheth"})


def _is_vm_guest(probes: Probes) -> bool:
    if _read(probes, "/sys/hypervisor/type") is not None:
        return True
    cpuinfo = _read(probes, "/proc/cpuinfo")
    return cpuinfo is not None and any(
        line.startswith("flags") and "hypervisor" in line.split() for line in cpuinfo.splitlines())


def link_is_wireless(probes: Probes, iface: str | None) -> bool | None:
    if not iface or "/" in iface or iface.startswith(".") or "\\" in iface:
        return None             # NEXT 428: an escaped name (hostnet.host_text) may be another link's real name: not known
    base = f"/sys/class/net/{iface}"
    uevent = _read(probes, f"{base}/uevent")
    if uevent is None:
        return None
    if "DEVTYPE=wlan" in uevent.splitlines():
        return True
    if _is_vm_guest(probes):
        return None
    device = _read(probes, f"{base}/device/uevent")
    if device is None:
        return None
    driver = next((line.split("=", 1)[1].strip() for line in device.splitlines()
                   if line.startswith("DRIVER=")), None)
    if not driver or driver in PARAVIRTUAL_DRIVERS or driver in TETHER_DRIVERS:
        return None
    return False


def scan_link(iface: str | None, probes: Probes) -> dict | None:
    """run.json's `scan_link` for the interface the first target is reached by; None = no interface."""
    return {"iface": iface, "wireless": link_is_wireless(probes, iface)} if iface else None
