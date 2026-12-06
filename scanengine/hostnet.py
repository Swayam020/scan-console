"""The `ip -4` questions this engine asks of its own host, answered on a host that has no `ip`.

Linux runs the argv it was given, unchanged. macOS ships no iproute2, so `run` answers the same
argv from `route`, `ifconfig` and `arp` and prints the answer in `ip`'s own line format: the three
readers of that format (`parsers.parse_route_get`, `parsers.parse_ip_addr`, `parsers.parse_ip_neigh`)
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
ROUTE_GATEWAY_RE = re.compile(r"^\s*gateway: (\S+)", re.M)
_ON_LINK_GATEWAY_RE = re.compile(r"link#\d+")      # macOS: an interface route, on the link itself
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
# NEXT 428: every read of this machine's own state (the `ip -4` reads, macOS's route/ifconfig/arp, the environment's
# fixed argvs) takes the output as BYTES and turns it into text here, the same on every host and in every locale. A
# Linux interface name may hold any byte but '/', ':' and whitespace, so each byte reads as: printable ASCII (but the
# backslash) itself; TAB and LF themselves (the only control bytes kept); a backslash two backslashes;
# any other byte the four characters \xNN (lowercase hex). Injective: two different outputs never read the same, so
# two interface names never read as one. errors="replace" made b"eth\xff" and b"eth\xfe" one name, and under
# backslashreplace a name that is literally the text eth\xff read as b"eth\xff": authority._leaks then took the other
# link for the scan link and passed (fail open). No byte a name may hold (a 0x1c-0x1f control; U+0085, U+2028, U+3000
# in UTF-8) becomes a separator that str.split, splitlines or \S would cut a line or a field at. Plain ASCII: nothing
# later raises writing or printing it. An escaped name fails closed where it would reach a tool: the guard's interface
# grammar refuses a backslash (grammar.iface).
_HOST_ESCAPES = tuple(chr(b) if (0x20 <= b < 0x7F and b != 0x5C) or b in (0x09, 0x0A)     # a tuple: no importer
                      else "\\\\" if b == 0x5C else f"\\x{b:02x}" for b in range(256))     # can change a read


def host_text(out: bytes | str | None) -> str:
    """One host read's output as text (see _HOST_ESCAPES). A str is hostnet's own macOS answer, built from reads this
    already turned into text (`_out`), and is kept as it is; None (no output) is ""."""
    if out is None:
        return ""
    if isinstance(out, str):
        return out
    return out.decode("latin-1").translate(_HOST_ESCAPES)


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
    ValueError); on macOS the `ip …` argv is answered by this module, and the caller's `timeout`
    (NEXT 66b r1: a hung `ip` refuses the run) bounds each read this module starts."""
    if not _allowed(argv):
        raise ValueError(f"hostnet runs only the engine's own ip -4 reads, not {list(argv or [])!r}")
    if sys.platform != "darwin":
        return subprocess.run(argv, **kw)
    return subprocess.CompletedProcess(argv, 0, stdout=_darwin_ip(list(argv[1:]), kw.get("timeout")),
                                       stderr="")


def _darwin_ip(args: list[str], timeout: float | None = None) -> str:
    """The `ip` answer macOS's own tools give. One `route get` is two spawns (`route -n get` and a
    full `ifconfig`), each bounded by `timeout`; the cost of the whole sweep on a laptop is
    unmeasured (NEXT 66b r1 minor 3)."""
    words = [a for a in args if not a.startswith("-")]
    if words[:2] == ["route", "get"] and len(words) == 3:
        route = _out(["route", "-n", "get", words[2]], timeout)
        iface = ROUTE_IFACE_RE.search(route)
        return route_src_line(words[2], iface.group(1), _out(["ifconfig"], timeout),
                              route_gateway(route)) if iface else ""
    if words[:1] == ["addr"]:
        return ifconfig_to_ip_addr(_out(["ifconfig"], timeout))
    if words[:1] == ["neigh"]:
        return arp_to_ip_neigh(_out(["arp", "-an"], timeout))
    return ""


def _out(argv: list[str], timeout: float | None = None) -> str:
    try:
        return host_text(subprocess.run(argv, capture_output=True, timeout=timeout).stdout)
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


def route_gateway(route_text: str) -> str | None:
    """The gateway macOS `route -n get` names, as `ip` would print its via: None only for a route on the link itself
    (no gateway line, or link#N, an interface route); any other word is a via (NEXT 433): an IPv6 next hop, and a
    MAC, which is a route added through a router's link address (safety r0 NIT-1)."""
    gw = ROUTE_GATEWAY_RE.search(route_text)
    if gw is None or _ON_LINK_GATEWAY_RE.fullmatch(gw.group(1)):
        return None
    return gw.group(1)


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
