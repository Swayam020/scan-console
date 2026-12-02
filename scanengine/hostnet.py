"""The `ip -4` questions this engine asks of its own host, answered on a host that has no `ip`.

Linux runs the argv it was given, unchanged. macOS ships no iproute2, so `run` answers the same
argv from `route`, `ifconfig` and `arp` and prints the answer in `ip`'s own line format: the three
readers of that format (`run.parse_route_src`, `parsers.parse_ip_addr`, `parsers.parse_ip_neigh`)
stay the only readers, and no caller has to know which host it is on. `run` refuses (ValueError)
any argv but the engine's own `ip -4` reads (neigh, addr, route get ADDRESS): it is not a way to start
another process."""
import ipaddress
import re
import subprocess
import sys

IFACE_RE = re.compile(r"^(\S+?): flags=")
# `inet 192.0.2.83 netmask 0xffffff00 broadcast …`, or point-to-point: `inet A --> B netmask 0x…`
INET_RE = re.compile(r"^\s+inet (\d+\.\d+\.\d+\.\d+) (?:--> \S+ )?netmask 0x([0-9a-fA-F]{1,8})")
# `? (192.0.2.1) at 0:0:5e:0:53:a on en0 ifscope [ethernet]`; `(incomplete)` is not an address
ARP_RE = re.compile(r"^\S+ \((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+) on (\S+)(.*)$")
ROUTE_IFACE_RE = re.compile(r"^\s*interface: (\S+)", re.M)
ROUTE_GATEWAY_RE = re.compile(r"^\s*gateway: (\d+\.\d+\.\d+\.\d+)", re.M)
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
# NEXT 428: how every read of this machine's own state (the `ip -4` reads, macOS's route/ifconfig/arp, the environment's
# fixed argvs) decodes its output: UTF-8 whatever the locale, an odd byte as the four ASCII characters `\xff`. A Linux
# interface name may hold any byte but '/', ':' and whitespace; strict decoding raised UnicodeDecodeError (scan run,
# the scope proposal and the authority check crashed). Never errors="replace": every odd byte would be the one U+FFFD,
# so two names differing only in odd bytes would read as ONE interface and authority._leaks would take another link for
# the scan link (fail open). backslashreplace keeps them apart and stays plain ASCII; such a name then fails closed where
# it would reach a tool (grammar.iface refuses it). Limit: an interface literally named `eth\xff` reads as b"eth\xff".
HOST_TEXT = {"text": True, "encoding": "utf-8", "errors": "backslashreplace"}


# The only argvs `run` starts: the engine's own read-only `ip -4` questions (discover's neighbours
# and addresses, run.py's route source and local addresses). hostnet is one of the few modules
# allowed to start a process (tests/test_stages.py S9 check), so it must not become a way around
# the guard: a scan tool, a shell or a changing `ip` command (addr add, route add) is refused.
_IP_READS = (("ip", "-4", "neigh"), ("ip", "-4", "-o", "addr", "show"), ("ip", "-4", "-o", "addr"))


def _allowed(argv) -> bool:
    argv = tuple(argv or ())
    if argv in _IP_READS:
        return True
    if len(argv) == 5 and argv[:4] == ("ip", "-4", "route", "get"):
        try:
            ipaddress.IPv4Address(argv[4])
        except ValueError:
            return False
        return True
    return False


def run(argv, **kw):
    """`subprocess.run` of one of the engine's own `ip -4` reads (anything else is refused with
    ValueError); on macOS the `ip …` argv is answered by this module."""
    if not _allowed(argv):
        raise ValueError(f"hostnet runs only the engine's own ip -4 reads, not {list(argv or [])!r}")
    if sys.platform != "darwin":
        return subprocess.run(argv, **kw)
    return subprocess.CompletedProcess(argv, 0, stdout=_darwin_ip(list(argv[1:])), stderr="")


def _darwin_ip(args: list[str]) -> str:
    words = [a for a in args if not a.startswith("-")]
    if words[:2] == ["route", "get"] and len(words) == 3:
        route = _out(["route", "-n", "get", words[2]])
        iface, gw = ROUTE_IFACE_RE.search(route), ROUTE_GATEWAY_RE.search(route)
        return route_src_line(words[2], iface.group(1), _out(["ifconfig"]),
                              gw.group(1) if gw else None) if iface else ""
    if words[:1] == ["addr"]:
        return ifconfig_to_ip_addr(_out(["ifconfig"]))
    if words[:1] == ["neigh"]:
        return arp_to_ip_neigh(_out(["arp", "-an"]))
    return ""


def _out(argv: list[str]) -> str:
    try:
        return subprocess.run(argv, capture_output=True, **HOST_TEXT).stdout
    except OSError:
        return ""


def ifconfig_to_ip_addr(text: str) -> str:
    """`ifconfig` -> the lines `ip -4 -o addr show` prints: `N: iface    inet ADDR/PREFIX`."""
    lines, iface, index = [], None, 0
    for line in text.splitlines():
        header = IFACE_RE.match(line)
        if header:
            iface, index = header.group(1), index + 1
            continue
        inet = INET_RE.match(line)
        if inet and iface:
            prefix = bin(int(inet.group(2), 16)).count("1")
            lines.append(f"{index}: {iface}    inet {inet.group(1)}/{prefix}")
    return "".join(f"{line}\n" for line in lines)


def arp_to_ip_neigh(text: str) -> str:
    """`arp -an` -> the lines `ip -4 neigh` prints: `ADDR dev IFACE lladdr MAC STATE`.

    macOS prints an octet without its leading zero (`0:0:5e`), so each is padded to the form
    every other tool here prints. Its table has no neighbour state: an entry that resolved is
    written STALE — in the table, not confirmed this second — which is the weakest state
    `parsers.NEIGH_LIVE` counts. The broadcast address and `permanent` entries (this host's own
    addresses, multicast) are not neighbours, and Linux lists none of them."""
    lines = []
    for line in text.splitlines():
        entry = ARP_RE.match(line)
        if not entry:
            continue
        addr, mac, iface, rest = entry.groups()
        mac = ":".join(octet.zfill(2) for octet in mac.lower().split(":"))
        if mac == BROADCAST_MAC or ipaddress.ip_address(addr).is_multicast:
            continue
        # BSD `permanent` (own addresses, `arp -s` statics): kept as PERMANENT, which host discovery
        # never reads (parsers.NEIGH_LIVE) and the gateway lookup does (ONECLICK-3)
        state = "PERMANENT" if "permanent" in rest.split() else "STALE"
        lines.append(f"{addr} dev {iface} lladdr {mac} {state}")
    return "".join(f"{line}\n" for line in lines)


def route_src_line(target: str, iface: str, ifconfig_text: str, gateway: str | None = None) -> str:
    """The `TARGET dev IFACE src ADDR` line `ip -4 route get` prints, from the interface macOS
    `route -n get` named: that interface's address on the target's own subnet when it has one (an
    interface may carry aliases), else its first address; nothing when it has none. A `gateway:`
    in the same `route` output is printed as `via GATEWAY`, as `ip` does."""
    via = f" via {gateway}" if gateway else ""
    first = None
    for line in ifconfig_to_ip_addr(ifconfig_text).splitlines():
        fields = line.split()
        if fields[1] != iface:
            continue
        mine = ipaddress.IPv4Interface(fields[3])
        if _in_network(target, mine.network):
            return f"{target}{via} dev {iface} src {mine.ip}\n"
        first = first or mine
    return f"{target}{via} dev {iface} src {first.ip}\n" if first else ""


def _in_network(target: str, network: ipaddress.IPv4Network) -> bool:
    try:
        return ipaddress.IPv4Address(target) in network
    except ValueError:
        return False
