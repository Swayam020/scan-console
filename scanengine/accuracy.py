"""ACC1: score a run against a ground-truth file, layer by layer (`scan validate`).

A truth file says what is really on each host it names, read from the host itself (a lab host's own listening sockets, its SMB
configuration), never from a scanner. Scoring compares the run's `inventory.json` with it and writes `accuracy.json`: per layer, what
both agree on, what the run missed and what it reported that isn't there. Every difference is one row with its class, so a failure
can be found, explained or turned into an engine fix, and the numbers can be compared across runs and engine versions.

Truth file (`version: 1`):

    hosts:
      192.0.2.21:                       # one IPv4 literal per host; a CIDR is refused (a truth is about one machine)
        tcp:
          must: {22: ssh, 445: microsoft-ds, 7680: null}   # listening AND reachable: a miss if absent (null = any service name)
          may: [135]                    # reachable through a rule we can't pin down: reporting it is right, missing it is no miss
          expected_miss: [5040]         # listening but firewalled: not reporting it is right, reporting it is noted, never an error
          never: [42050]                # loopback-only, or a firewall rule with nothing listening: reporting it is a false positive
        smb_signing: required           # required | not-required
        smbv1: false

A port in two lists is refused. A device the truth doesn't name is counted (`untracked`) and never scored: a subnet run may hold
many hosts while the truth describes a few. Nothing here reads the network.

`index_runs` scores every run of a site against one truth file (`scan validate --site S --all`), oldest first, so the rates can be
read as a trend across runs and engine versions; `trend_lines` is the short text of it.
"""
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine.run import RUN_ID_RE, check_schema

TRUTH_VERSION = 1
TOP_KEYS = {"version", "hosts"}
HOST_KEYS = {"tcp", "smb_signing", "smbv1"}
TCP_KEYS = ("must", "may", "expected_miss", "never")
SIGNING = ("required", "not-required")
# service names that mean the same thing to a scanner: the truth's word on the left, what a tool may print on the right
SERVICE_ALIASES = {"microsoft-ds": {"microsoft-ds", "smb", "netbios-ssn"}, "ssh": {"ssh"},
                   "netbios-ssn": {"netbios-ssn"}, "http": {"http", "wsdapi", "http-alt"},
                   "https": {"https", "ssl/http", "http"}, "rdp": {"rdp", "ms-wbt-server"},
                   "ms-wbt-server": {"rdp", "ms-wbt-server"}}


class TruthError(ValueError):
    """A truth file that can't be scored against; str() names the file and the key."""


class _UniqueKeys(yaml.SafeLoader):
    """yaml.safe_load, except a key given twice in one mapping is an error instead of the last one silently winning."""


def _unique_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise TruthError(f"key {key!r} is given twice (line {key_node.start_mark.line + 1})")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


@dataclass(frozen=True)
class HostTruth:
    tcp: bool = False                                 # False: the truth says nothing about ports, so none are scored
    must: dict = field(default_factory=dict)          # port -> expected service name, or None for any
    may: frozenset = frozenset()
    expected_miss: frozenset = frozenset()
    never: frozenset = frozenset()
    smb_signing: str | None = None
    smbv1: bool | None = None


def _ports(value, where: str) -> list[int]:
    if not isinstance(value, list):
        raise TruthError(f"{where}: must be a list of TCP ports")
    out = []
    for p in value:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise TruthError(f"{where}: {p!r} is not a TCP port (1-65535)")
        out.append(p)
    return out


def _tcp(tcp, where: str):
    """A host's `tcp:` section as (must, may, expected_miss, never). Only an absent value is empty: `false`, `0` or `[]`
    where a mapping or a list belongs is a mistake to refuse, never "nothing listens"."""
    if not isinstance(tcp, dict) or set(tcp) - set(TCP_KEYS):
        raise TruthError(f"{where}.tcp: must be a mapping of {', '.join(TCP_KEYS)}")
    must_spec = tcp.get("must")
    if must_spec is None:
        must_spec = {}
    if not isinstance(must_spec, dict):
        raise TruthError(f"{where}.tcp.must: must map each port to a service name (or null)")
    must = {}
    for p, svc in must_spec.items():
        _ports([p], f"{where}.tcp.must")
        if svc is not None and not isinstance(svc, str):
            raise TruthError(f"{where}.tcp.must.{p}: the service is a name or null")
        must[p] = svc.lower() if isinstance(svc, str) else None
    lists = {}
    for k in TCP_KEYS[1:]:
        v = tcp.get(k)
        lists[k] = [] if v is None else _ports(v, f"{where}.tcp.{k}")
    seen: dict[int, str] = {p: "must" for p in must}
    for k, ports in lists.items():
        for p in ports:
            if p in seen:
                raise TruthError(f"{where}.tcp: port {p} is in both {seen[p]} and {k}")
            seen[p] = k
    return must, frozenset(lists["may"]), frozenset(lists["expected_miss"]), frozenset(lists["never"])


def _host(ip: str, spec, path) -> HostTruth:
    where = f"{path}: hosts.{ip}"
    if spec is None:
        spec = {}
    if not isinstance(spec, dict):
        raise TruthError(f"{where}: must be a mapping")
    unknown = set(spec) - HOST_KEYS
    if unknown:
        raise TruthError(f"{where}: unknown key(s) {', '.join(sorted(map(str, unknown)))} (known: {', '.join(sorted(HOST_KEYS))})")
    scored = spec.get("tcp") is not None
    must, may, expected_miss, never = _tcp(spec["tcp"], where) if scored else ({}, frozenset(), frozenset(), frozenset())
    signing = spec.get("smb_signing")
    if signing is not None and signing not in SIGNING:
        raise TruthError(f"{where}.smb_signing: {signing!r} is not one of {', '.join(SIGNING)}")
    smbv1 = spec.get("smbv1")
    if smbv1 is not None and not isinstance(smbv1, bool):
        raise TruthError(f"{where}.smbv1: must be true or false")
    return HostTruth(tcp=scored, must=must, may=may, expected_miss=expected_miss, never=never,
                     smb_signing=signing, smbv1=smbv1)


def parse_truth(data: bytes, path) -> dict[str, HostTruth]:
    """A truth file's bytes as {ip: HostTruth}, or a TruthError naming `path` and the key that is wrong. Parsing the bytes
    the caller read lets it hash exactly what was scored."""
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=_UniqueKeys)
    except TruthError as exc:
        raise TruthError(f"{path}: {exc}") from None
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise TruthError(f"{path}: unreadable: {exc}") from None
    if not isinstance(doc, dict):
        raise TruthError(f"{path}: must be a mapping with version and hosts")
    unknown = set(doc) - TOP_KEYS
    if unknown:
        raise TruthError(f"{path}: unknown top-level key(s) {', '.join(sorted(map(str, unknown)))} (known: version, hosts)")
    version = doc.get("version")
    if type(version) is not int or version != TRUTH_VERSION:
        raise TruthError(f"{path}: version must be {TRUTH_VERSION}")
    hosts = doc.get("hosts")
    if not isinstance(hosts, dict):
        raise TruthError(f"{path}: hosts must be a mapping of IPv4 address -> facts")
    if not hosts:
        raise TruthError(f"{path}: hosts: no hosts (a truth that describes nothing would always score clean)")
    out = {}
    for ip, spec in hosts.items():
        try:
            ipaddress.IPv4Address(str(ip))
        except ValueError:
            raise TruthError(f"{path}: hosts.{ip}: not one IPv4 address (a truth describes one machine)") from None
        out[str(ip)] = _host(str(ip), spec, path)
    return out


def load_truth(path: Path) -> dict[str, HostTruth]:
    """The truth file at `path` (see `parse_truth`)."""
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise TruthError(f"{path}: unreadable: {exc}") from None
    return parse_truth(data, path)


def check_inventory(devices) -> None:
    """Refuse (ValueError) an inventory scoring can't read: a list of device mappings, each naming its addresses (`ips`, a
    list of strings, or `id`), its ports a list of mappings with an integer `port`. A refusal is never scored as a result."""
    if not isinstance(devices, list):
        raise ValueError("inventory.json must be a list of devices")
    for n, d in enumerate(devices):
        if not isinstance(d, dict):
            raise ValueError(f"device {n} is not a mapping")
        ips = d.get("ips", [d.get("id")] if "id" in d else None)
        if not isinstance(ips, list) or not all(isinstance(i, str) for i in ips):
            raise ValueError(f"device {n}: ips must be a list of addresses")
        ports = d.get("ports", [])
        if not isinstance(ports, list):
            raise ValueError(f"device {n}: ports must be a list")
        for p in ports:
            if not isinstance(p, dict) or isinstance(p.get("port"), bool) or not isinstance(p.get("port"), int):
                raise ValueError(f"device {n}: a port entry has no integer port")


def _ips(device: dict) -> list[str]:
    """A device's addresses: its `ips`, else its `id`. One function for finding a host and for counting the untracked."""
    ips = device.get("ips")
    return ips if isinstance(ips, list) else ([device["id"]] if device.get("id") else [])


def _smbv1(device: dict):
    value = (device.get("smb") or {}).get("smbv1")
    if isinstance(value, str):
        return {"enabled": True, "disabled": False}.get(value.lower())
    return value if isinstance(value, bool) else None


def _service_ok(expected: str, reported: str) -> bool:
    return reported.lower() in SERVICE_ALIASES.get(expected, {expected})


def _rate(n: int, d: int):
    """n/d, or None when there was nothing to measure: "no data" never reads as a perfect 0."""
    return n / d if d else None


def score(devices: list[dict], truth: dict[str, HostTruth]) -> dict:
    """Per-layer counts, rates and one row per scored item. `clean` is True only when nothing the truth knows was missed, wrong or
    left unchecked, and nothing it rules out was reported. Call `check_inventory` first on anything read from a file."""
    by_ip = {ip: d for d in devices for ip in _ips(d)}
    rows = []
    hosts = {"found": 0, "miss": 0, "untracked": sum(1 for d in devices if not set(_ips(d)) & set(truth))}
    tcp = {"found": 0, "miss": 0, "false_positive": 0, "may": 0, "expected_miss": 0}
    service = {"right": 0, "wrong": 0}
    signing = {"right": 0, "wrong": 0, "unchecked": 0}
    smbv1 = {"right": 0, "wrong": 0, "unchecked": 0}
    must_total = reported_total = 0

    def row(layer, host, item, cls, detail=""):
        rows.append({"layer": layer, "host": host, "item": item, "class": cls, "detail": detail})

    for ip, t in sorted(truth.items()):
        dev = by_ip.get(ip)
        if dev is None:
            hosts["miss"] += 1
            row("hosts", ip, ip, "miss", "in the truth file, not in the run")
            # a host the run never found missed every port it must have shown: they count, so a missed host can't
            # leave the port miss rate at nothing
            for p in sorted(t.must):
                tcp["miss"] += 1
                row("tcp", ip, f"tcp/{p}", "miss", "host not in the run")
            must_total += len(t.must)
            continue
        hosts["found"] += 1
        if t.tcp:
            reported = {p["port"]: p for p in dev.get("ports", []) if p.get("proto", "tcp") == "tcp"}
            must_total += len(t.must)
            reported_total += len(reported)
            for p, svc in sorted(t.must.items()):
                if p not in reported:
                    tcp["miss"] += 1
                    row("tcp", ip, f"tcp/{p}", "miss", "listening and reachable, not reported")
                    continue
                tcp["found"] += 1
                row("tcp", ip, f"tcp/{p}", "found")
                got = reported[p].get("service") or ""
                if svc is not None:
                    if _service_ok(svc, got):
                        service["right"] += 1
                    else:
                        service["wrong"] += 1
                        row("service", ip, f"tcp/{p}", "service_wrong", f"reported {got!r}, truth {svc!r}")
            for p in sorted(set(reported) - set(t.must)):
                got = f"{reported[p].get('service') or ''} {reported[p].get('product') or ''}".strip()
                if p in t.may:
                    tcp["may"] += 1
                    row("tcp", ip, f"tcp/{p}", "may", got)
                elif p in t.expected_miss:
                    tcp["expected_miss"] += 1
                    row("tcp", ip, f"tcp/{p}", "expected_miss", f"reported although firewalled: {got}")
                else:
                    tcp["false_positive"] += 1
                    why = "never listening or loopback-only" if p in t.never else "not in the truth file"
                    row("tcp", ip, f"tcp/{p}", "false_positive", f"{why}: {got}")
        if t.smb_signing is not None:
            got = dev.get("smb_signing")
            key = "unchecked" if got is None else ("right" if got == t.smb_signing else "wrong")
            signing[key] += 1
            if key != "right":
                row("smb_signing", ip, "smb_signing", key, f"reported {got!r}, truth {t.smb_signing!r}")
        if t.smbv1 is not None:
            got = _smbv1(dev)
            key = "unchecked" if got is None else ("right" if got == t.smbv1 else "wrong")
            smbv1[key] += 1
            if key != "right":
                row("smbv1", ip, "smbv1", key, f"reported {got!r}, truth {t.smbv1!r}")

    tcp["miss_rate"] = _rate(tcp["miss"], must_total)
    tcp["fp_rate"] = _rate(tcp["false_positive"], reported_total)
    clean = not (hosts["miss"] or tcp["miss"] or tcp["false_positive"] or service["wrong"]
                 or signing["wrong"] or signing["unchecked"] or smbv1["wrong"] or smbv1["unchecked"])
    return {"clean": clean, "layers": {"hosts": hosts, "tcp": tcp, "service": service,
                                       "smb_signing": signing, "smbv1": smbv1}, "rows": rows}


def summary_lines(result: dict) -> list[str]:
    """The table `scan validate` prints: one line per layer, then every non-agreeing row."""
    lines = [f"{layer:<12} " + "  ".join(f"{k}={v}" for k, v in counts.items())
             for layer, counts in result["layers"].items()]
    lines += [f"  {r['class']:<15} {r['host']} {r['item']} {r['detail']}".rstrip()
              for r in result["rows"] if r["class"] not in ("found",)]
    lines.append("clean: no miss, no false positive" if result["clean"] else "NOT clean: see the rows above")
    return lines


# the per-layer rates an index keeps for each run, in the order the trend prints them; lower is better for every one
# None = nothing to measure under this truth (see _rate), printed as n/a
RATE_KEYS = ("hosts_miss_rate", "tcp_miss_rate", "tcp_fp_rate", "service_wrong_rate",
             "smb_signing_wrong_rate", "smb_signing_unchecked_rate", "smbv1_wrong_rate", "smbv1_unchecked_rate")


def rates(result: dict) -> dict:
    """One scored run reduced to its per-layer rates; None where the layer had nothing to measure (never a perfect 0)."""
    lay = result["layers"]
    h, s = lay["hosts"], lay["service"]
    out = {"hosts_miss_rate": _rate(h["miss"], h["found"] + h["miss"]),
           "tcp_miss_rate": lay["tcp"]["miss_rate"], "tcp_fp_rate": lay["tcp"]["fp_rate"],
           "service_wrong_rate": _rate(s["wrong"], s["right"] + s["wrong"])}
    for layer in ("smb_signing", "smbv1"):
        c = lay[layer]
        total = c["right"] + c["wrong"] + c["unchecked"]
        out[f"{layer}_wrong_rate"] = _rate(c["wrong"], total)
        out[f"{layer}_unchecked_rate"] = _rate(c["unchecked"], total)
    return out


def _run_folders(site_dir: Path) -> list[Path]:
    """The site's run folders, oldest id first, with the checks scanengine/purge.py:run_dirs applies: a name RUN_ID_RE
    fullmatches, a real directory, not a symlink, resolving inside this site."""
    if not site_dir.is_dir():
        return []
    root = site_dir.resolve()
    return [e for e in sorted(site_dir.iterdir(), key=lambda p: p.name)
            if RUN_ID_RE.fullmatch(e.name) and not e.is_symlink() and e.is_dir() and e.resolve().parent == root]


def _run_meta(run_dir: Path) -> dict:
    """What the index quotes from run.json, read raw (an engine commit is a key RunState doesn't know yet); a missing or
    unreadable run.json gives None for each, never a stop: the inventory is what gets scored."""
    try:
        raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            check_schema(raw, run_dir / "run.json")    # a newer major reads as unreadable (SCH1)
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return {k: raw.get(k) for k in ("started", "profile", "state", "engine_commit")}


def index_runs(site_dir: Path, truth: dict[str, HostTruth]) -> dict:
    """Every run of a site scored against one truth: `runs` (oldest first: run id, run.json facts, clean, rates) and
    `skipped` (a run folder with no inventory.json, or one that won't parse, with the reason). Writes nothing."""
    runs, skipped = [], []
    for d in _run_folders(Path(site_dir)):
        inv = d / "inventory.json"
        if not inv.is_file():
            skipped.append({"run": d.name, "reason": "no inventory.json"})
            continue
        try:
            devices = json.loads(inv.read_text(encoding="utf-8"))
            check_inventory(devices)                  # the same refusal a single-run `scan validate` gives
            result = score(devices, truth)
        except (OSError, ValueError) as exc:
            skipped.append({"run": d.name, "reason": f"unreadable inventory.json: {exc}"})
            continue
        runs.append({"run": d.name, **_run_meta(d), "clean": result["clean"], "rates": rates(result),
                     "layers": result["layers"]})
    return {"runs": runs, "skipped": skipped}


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{round(x * 100)}%"


def _direction(a: float | None, b: float | None) -> str:
    # "no data" on either side is not a measurement, so it is never an improvement or a regression
    if a is None or b is None:
        return "not comparable"
    return "better" if b < a else "worse"


def trend_lines(index: dict) -> list[str]:
    """The short text of an index: one line per scored run (oldest first), then each rate that moved between the last two runs."""
    lines = [f"{'run':<17} {'result':<10} " + " ".join(k.replace("_rate", "") for k in RATE_KEYS)]
    for r in index["runs"]:
        lines.append(f"{r['run']:<17} {'clean' if r['clean'] else 'NOT clean':<10} "
                     + " ".join(_pct(r["rates"][k]) for k in RATE_KEYS)
                     + (f"  engine {r['engine_commit']}" if r.get("engine_commit") else ""))
    lines += [f"  skipped {s['run']}: {s['reason']}" for s in index["skipped"]]
    if len(index["runs"]) < 2:
        lines.append("only one scored run: nothing to compare yet" if index["runs"] else "no scored run")
        return lines
    prev, last = index["runs"][-2], index["runs"][-1]
    moved = [(k, prev["rates"][k], last["rates"][k]) for k in RATE_KEYS if prev["rates"][k] != last["rates"][k]]
    lines.append(f"since {prev['run']}:" + ("" if moved else " no rate changed"))
    lines += [f"  {k} {_pct(a)} -> {_pct(b)} ({_direction(a, b)})" for k, a, b in moved]
    return lines
