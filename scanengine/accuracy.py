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
"""
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

TRUTH_VERSION = 1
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


@dataclass(frozen=True)
class HostTruth:
    must: dict = field(default_factory=dict)          # port -> expected service name, or None for any
    may: frozenset = frozenset()
    expected_miss: frozenset = frozenset()
    never: frozenset = frozenset()
    smb_signing: str | None = None
    smbv1: bool | None = None


def _ports(value, where: str) -> list[int]:
    if not isinstance(value, (list, tuple, set)):
        raise TruthError(f"{where}: must be a list of TCP ports")
    out = []
    for p in value:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise TruthError(f"{where}: {p!r} is not a TCP port (1-65535)")
        out.append(p)
    return out


def _host(ip: str, spec, path: Path) -> HostTruth:
    where = f"{path}: hosts.{ip}"
    if spec is None:
        spec = {}
    if not isinstance(spec, dict):
        raise TruthError(f"{where}: must be a mapping")
    unknown = set(spec) - HOST_KEYS
    if unknown:
        raise TruthError(f"{where}: unknown key(s) {', '.join(sorted(map(str, unknown)))} (known: {', '.join(sorted(HOST_KEYS))})")
    tcp = spec.get("tcp") or {}
    if not isinstance(tcp, dict) or set(tcp) - set(TCP_KEYS):
        raise TruthError(f"{where}.tcp: must be a mapping of {', '.join(TCP_KEYS)}")
    must_spec = tcp.get("must") or {}
    if not isinstance(must_spec, dict):
        raise TruthError(f"{where}.tcp.must: must map each port to a service name (or null)")
    must = {}
    for p, svc in must_spec.items():
        _ports([p], f"{where}.tcp.must")
        if svc is not None and not isinstance(svc, str):
            raise TruthError(f"{where}.tcp.must.{p}: the service is a name or null")
        must[p] = svc.lower() if isinstance(svc, str) else None
    lists = {k: _ports(tcp.get(k) or [], f"{where}.tcp.{k}") for k in TCP_KEYS[1:]}
    seen: dict[int, str] = {p: "must" for p in must}
    for k, ports in lists.items():
        for p in ports:
            if p in seen:
                raise TruthError(f"{where}.tcp: port {p} is in both {seen[p]} and {k}")
            seen[p] = k
    signing = spec.get("smb_signing")
    if signing is not None and signing not in SIGNING:
        raise TruthError(f"{where}.smb_signing: {signing!r} is not one of {', '.join(SIGNING)}")
    smbv1 = spec.get("smbv1")
    if smbv1 is not None and not isinstance(smbv1, bool):
        raise TruthError(f"{where}.smbv1: must be true or false")
    return HostTruth(must=must, may=frozenset(lists["may"]), expected_miss=frozenset(lists["expected_miss"]),
                     never=frozenset(lists["never"]), smb_signing=signing, smbv1=smbv1)


def load_truth(path: Path) -> dict[str, HostTruth]:
    """The truth file as {ip: HostTruth}, or a TruthError naming the file and the key that is wrong."""
    path = Path(path)
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise TruthError(f"{path}: unreadable: {exc}") from None
    if not isinstance(doc, dict) or doc.get("version") != TRUTH_VERSION:
        raise TruthError(f"{path}: version must be {TRUTH_VERSION}")
    hosts = doc.get("hosts")
    if not isinstance(hosts, dict):
        raise TruthError(f"{path}: hosts must be a mapping of IPv4 address -> facts")
    out = {}
    for ip, spec in hosts.items():
        try:
            ipaddress.IPv4Address(str(ip))
        except ValueError:
            raise TruthError(f"{path}: hosts.{ip}: not one IPv4 address (a truth describes one machine)") from None
        out[str(ip)] = _host(str(ip), spec, path)
    return out


def _smbv1(device: dict):
    value = (device.get("smb") or {}).get("smbv1")
    if isinstance(value, str):
        return {"enabled": True, "disabled": False}.get(value.lower())
    return value if isinstance(value, bool) else None


def _service_ok(expected: str, reported: str) -> bool:
    return reported.lower() in SERVICE_ALIASES.get(expected, {expected})


def _rate(n: int, d: int) -> float:
    return n / d if d else 0.0


def score(devices: list[dict], truth: dict[str, HostTruth]) -> dict:
    """Per-layer counts, rates and one row per scored item. `clean` is True only when nothing the truth knows was missed, wrong or
    left unchecked, and nothing it rules out was reported."""
    by_ip = {ip: d for d in devices for ip in d.get("ips", [d.get("id")])}
    rows = []
    hosts = {"found": 0, "miss": 0, "untracked": sum(1 for d in devices if not set(d.get("ips", [])) & set(truth))}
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
            continue
        hosts["found"] += 1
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
