"""Fake scanner binaries and a synthetic 1,000-device network for the scale schedule test.

`write_tools` writes executable Python scripts (`#!<python> -I`) named nmap, naabu, httpx, nuclei
and testssl into a folder under the test's tmp_path and returns the `tool_paths` dict a Guard takes
(testssl-mass is the same file as testssl, as in scanengine.tools.paths). Each script reads only
the argv it needs (targets, rate, output paths), sleeps the simulated time of its call times
SCALE_FACTOR, writes the minimal output the stage's parser reads, and appends one line

    family start end ip,ip,... tag sim

to the file named by FAKE_LOG (start/end are time.monotonic(), the tool process's own clock; `tag`
is the basename of the call's output file (for nmap ports/ and versions/ calls, `ports/<n>.xml`), so a
test can tell a discover call from a versions one; `sim` is the simulated seconds the call took, before SCALE_FACTOR: what a schedule replay adds up, free of
the jitter a 1 ms sleep has under load).
A testssl-mass call writes one line per child (family testssl), not one for the parent: the children
are what run side by side. That file is the ground truth the guard's audit lines are checked against.

Addresses: 198.18.0.0/22 (RFC 2544 benchmarking space, never routed; pen ruling R24), only here.
No network is touched and no real binary runs: nothing in this module imports a scanner.
"""
import ipaddress
import json
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCALE_FACTOR = 0.001
TOOL_NAMES = ("nmap", "naabu", "httpx", "nuclei", "testssl")

# Simulated seconds, from the scan-speed spec section 3 (office /24, run of 20 Nov, measured) and the
# per-unit costs of section 6.7. A script sleeps (these) x SCALE_FACTOR.
TIMING = {
    # section 3 row 1: discover (nmap -sn) 39 s for the office /24: per ADDRESS swept (254), not per
    # live host (75), as a sweep probes every address
    "sn_s_per_address": 39 / 254,
    # section 3 row 3: naabu 4 min 13 s for 75 hosts x 1,000 ports at 300 pps, "exactly rate-bound":
    # a call takes hosts x ports / its injected -rate (the guard's, read from argv), so this is no constant
    "naabu_probes_per_host_top": 1000,
    # section 3 row 3: "naabu extra ports + nmap confirm 36 s" over 54 hosts
    "confirm_s_per_host": 36 / 54,
    # ESTIMATE, not a measurement: section 6.7's own planning figure ("ceil(hosts/slots) x 60 s"),
    # one -sV call per host. Section 3 measured one 6 min call over 32 hosts, no per-host figure.
    "versions_s_per_host": 60,
    # section 3 row 6 (pass A: about 2,726 requests per service, measured). Pass B is an ESTIMATE, not
    # a measurement: section 6.7's target of 3,700 requests per service in all, less pass A. Today's
    # measured pass B is about 3,858 per service (section 3); see SENSITIVITY in the test.
    "nuclei_pass_a_requests_per_url": 2726,
    "nuclei_pass_b_requests_per_url": 3700 - 2726,
    # httpx: one request per URL at its -rl (section 6.2: min(web_rps, 50))
    "httpx_requests_per_url": 1,
    # ESTIMATE, not a measurement: section 4's "290 targets, 4 at a time, about 1 min each" (the one
    # tls run of 20 Nov failed, section 3, so no measured per-target time exists)
    "testssl_s_per_target": 60,
}

NET_RANGE, FRAGILE_RANGE, SCANNER = "198.18.0.0/22", "198.18.0.0/28", "198.18.0.1"
LIVE, FRAGILE_LIVE = 1000, 14           # section 4: ~1,000 live; the first 14 (the whole fragile /28) are network gear
EXTRA_PORT = 11434                      # an AI service port: found only by the extra naabu call


@dataclass
class FakeNetwork:
    range: str = NET_RANGE
    fragile_range: str = FRAGILE_RANGE
    scanner: str = SCANNER
    live: list[str] = field(default_factory=list)
    fragile_live: list[str] = field(default_factory=list)
    naabu: dict[str, list[int]] = field(default_factory=dict)       # what naabu's top-1000 finds
    confirmed: dict[str, list[int]] = field(default_factory=dict)   # what nmap's connect confirms
    extra: dict[str, list[int]] = field(default_factory=dict)       # what naabu's extra call finds
    names: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @classmethod
    def build(cls) -> "FakeNetwork":
        """Section 4's mix, by rule (no randomness): of 1,000 live, 14 are network gear (the fragile /28; ports 22, 80,
        443); of the rest 7 in 10 have a port naabu finds (about 700 in all), 6 in 10 of those are
        confirmed by nmap (about 430 version targets; the others are filtered by a middlebox and nmap
        sees nothing). Of the confirmed, 3 in 5 serve a web page (about 250: https on 443, or http on
        8080), and 443 plus ldaps on 636 (a third of hosts, some with both) give about 290 TLS targets."""
        net = cls()
        first = ipaddress.IPv4Address("198.18.0.2")
        net.live = [str(first + i) for i in range(LIVE)]
        net.fragile_live = net.live[:FRAGILE_LIVE]
        for ip in net.fragile_live:
            net.naabu[ip] = net.confirmed[ip] = [22, 80, 443]
        found = k = 0
        for ip in net.live[FRAGILE_LIVE:]:
            index = net.live.index(ip) - FRAGILE_LIVE
            if index % 10 >= 7:
                continue                                    # no open port at all
            found += 1
            if found % 5 in (3, 4):                         # naabu sees it, nmap's confirm does not
                net.naabu[ip] = [3389]
                continue
            ports = {0: [443], 1: [443], 2: [8080]}.get(k % 5, [])
            if k % 10 in (1, 3, 6):
                ports = [*ports, 636]
            if k % 3 == 0:
                ports = [22, *ports]
            if k % 4 == 0:
                ports = [*ports, 445]
            net.naabu[ip] = net.confirmed[ip] = sorted(ports or [22])
            if k in (10, 11, 12):                           # three hosts with an AI port
                net.extra[ip] = [EXTRA_PORT]
                net.confirmed[ip] = sorted([*net.confirmed[ip], EXTRA_PORT])
            k += 1
        web = [ip for ip in net.live[FRAGILE_LIVE:] if 443 in net.confirmed.get(ip, ())]
        # a few names sharing an IP: two names on one device, a third on another
        net.names = {"app.example.com": (web[20],), "api.example.com": (web[20],),
                     "portal.example.com": (web[21],),
                     "gw.example.com": (net.fragile_live[0],)}   # a name on a fragile device (invariant 3)
        return net

    def version_targets(self) -> list[str]:
        return [ip for ip, ports in self.confirmed.items() if ports]

    def web_services(self) -> int:
        return sum(1 for ip in self.confirmed if ip not in self.fragile_live
                   for p in self.confirmed[ip] if p in (443, 8080, EXTRA_PORT))

    def tls_targets(self) -> int:
        return sum(1 for ip in self.confirmed if ip not in self.fragile_live
                   for p in self.confirmed[ip] if p in (443, 636))

    def as_json(self) -> dict:
        return {"scale": SCALE_FACTOR, "timing": TIMING, "naabu": self.naabu,
                "confirmed": self.confirmed, "extra": self.extra, "live": self.live}


# --- the scripts --------------------------------------------------------------------------------

_COMMON = '''
import hashlib, json, os, re, sys, threading, time
from urllib.parse import urlsplit

NET = json.load(open(os.environ["FAKE_NET"]))
TIMING = NET["timing"]
SCALE = float(os.environ.get("FAKE_SCALE", NET["scale"]))
ARGS = sys.argv[1:]
IPV4 = re.compile(r"\\d{1,3}(\\.\\d{1,3}){3}")


def val(flag):
    return ARGS[ARGS.index(flag) + 1] if flag in ARGS else None


def values(flag):
    return [ARGS[i + 1] for i, a in enumerate(ARGS) if a == flag]


def note(family, start, ips, tag, sim):
    line = f"{family} {start:.6f} {time.monotonic():.6f} {','.join(ips)} {tag} {sim:.3f}\\n"
    fd = os.open(os.environ["FAKE_LOG"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)


def simulate(seconds):
    time.sleep(seconds * SCALE)


def url_ip(url):
    return urlsplit(url).hostname


SERVICES = {22: ("ssh", "OpenSSH", ""), 80: ("http", "nginx", ""), 443: ("https", "nginx", "ssl"),
            445: ("microsoft-ds", "", ""), 636: ("ldap", "OpenLDAP", "ssl"),
            3389: ("ms-wbt-server", "", ""), 8080: ("http", "nginx", ""), 11434: ("http", "Ollama", "")}


def service_xml(port, ip):
    name, product, tunnel = SERVICES.get(port, ("unknown", "", ""))
    scripts = ""
    if tunnel:
        scripts = ('<script id="ssl-cert" output="Subject: commonName=%s.example.com">'
                   '<elem key="sha1">%s</elem></script>'
                   % (ip, hashlib.sha1(f"{ip}:{port}".encode()).hexdigest()))
    return ('<port protocol="tcp" portid="%d"><state state="open"/>'
            '<service name="%s" product="%s" version="1.0"/>%s</port>' % (port, name, product, scripts))


def host_xml(ip, ports=(), full=False):
    body = "".join(service_xml(p, ip) if full else
                   '<port protocol="tcp" portid="%d"><state state="open"/></port>' % p for p in ports)
    return ('<host><status state="up"/><address addr="%s" addrtype="ipv4"/><ports>%s</ports></host>'
            % (ip, body))


def write_xml(path, hosts):
    with open(path, "w") as f:
        f.write("<?xml version='1.0'?><nmaprun>" + "".join(hosts) + "</nmaprun>")
'''

_NMAP = '''
start = time.monotonic()
out = val("-oX")
targets = [a for a in ARGS if IPV4.fullmatch(a)]
live = set(NET["live"])
if "-sn" in ARGS:                                   # discover: one sweep over the whole range
    sim = TIMING["sn_s_per_address"] * len(targets)
    simulate(sim)
    write_xml(out, [host_xml(ip) for ip in targets if ip in live])
else:
    wanted = {int(p) for p in val("-p").split(",")}
    full = "-sV" in ARGS                            # versions: service names and ssl-cert scripts
    sim = (TIMING["versions_s_per_host"] if full else TIMING["confirm_s_per_host"]) * len(targets)
    simulate(sim)
    write_xml(out, [host_xml(ip, [p for p in NET["confirmed"].get(ip, []) if p in wanted], full)
                    for ip in targets])
note("nmap", start, targets, os.path.relpath(out, os.path.dirname(os.path.dirname(out)))
     if os.path.basename(os.path.dirname(out)) in ("versions", "ports") else os.path.basename(out), sim)
'''

_NAABU = '''
start = time.monotonic()
ips = val("-host").split(",")
rate = int(val("-rate"))                            # the guard's own injected rate: time = probes / rate
if "-p" in ARGS:
    ports = {int(p) for p in val("-p").split(",")}
    found = {ip: [p for p in NET["extra"].get(ip, []) if p in ports] for ip in ips}
    probes = len(ips) * len(ports)
else:
    found = {ip: NET["naabu"].get(ip, []) for ip in ips}
    probes = len(ips) * TIMING["naabu_probes_per_host_top"]
sim = probes / rate
simulate(sim)
out = val("-o")
with open(out, "w") as f:
    for ip, ports in found.items():
        for p in ports:
            f.write(json.dumps({"host": ip, "ip": ip, "port": p}) + "\\n")
note("naabu", start, ips, os.path.basename(out), sim)
'''

_HTTPX = '''
start = time.monotonic()
urls = values("-u")
host = (val("-H") or "").replace("Host: ", "")      # a name call: the same address under a name
sim = TIMING["httpx_requests_per_url"] * len(urls) / int(val("-rl"))
simulate(sim)
TECH = [["Nginx"], ["Nginx", "HSTS"], ["Apache HTTP Server", "PHP"]]
out = val("-o")
with open(out, "w") as f:
    for url in urls:
        parts = urlsplit(url)
        body = hashlib.sha256(f"{parts.hostname}:{parts.port}:{host}".encode()).hexdigest()
        f.write(json.dumps({
            "url": url, "host": parts.hostname, "port": str(parts.port), "scheme": parts.scheme,
            "status_code": 200, "title": "welcome", "webserver": "nginx",
            "tech": TECH[int(parts.hostname.split(".")[-1]) % 3],
            "header": {"server": "nginx", "content-type": "text/html"},
            "hash": {"body_sha256": body},
            **({"tls": {"host": parts.hostname}} if parts.scheme == "https" else {})}) + "\\n")
note("httpx", start, sorted({url_ip(u) for u in urls}), os.path.basename(out), sim)
'''

_NUCLEI = '''
start = time.monotonic()
urls = values("-u")
out = val("-jle")
# the pass from the file it writes (as tests/helpers.nuclei_pass_b), not from -stats: a B1 -t call
# asks for -stats too (NEXT 58 e). nuclei-pass-a[-<name>].jsonl / nuclei-pass-b[-<name>].jsonl
# under today, nuclei/<ip>[-<name>]-a.jsonl / -b.jsonl per device
name = os.path.basename(out)
pass_a = (name.startswith("nuclei-pass-a") if name.startswith("nuclei-pass-")
          else name.endswith("-a.jsonl"))
per_url = TIMING["nuclei_pass_a_requests_per_url" if pass_a else "nuclei_pass_b_requests_per_url"]
total = per_url * len(urls)
if "-stats" in ARGS:
    print("[INF] Requests: 0/%d" % total, file=sys.stderr, flush=True)   # stderr, as nuclei 3.11.1 (NEXT 388 r1 NIT-4)
sim = total / int(val("-rl"))                                # the guard's own injected -rl
simulate(sim)
open(out, "w").close()                                       # no findings: an empty export
note("nuclei", start, sorted({url_ip(u) for u in urls}), os.path.basename(out), sim)
'''

_TESTSSL = '''
ROWS = [{"id": "service", "severity": "INFO", "finding": "HTTP", "port": "443"}]


def check(target, jsonfile, logfile=None):
    host, _, port = target.rpartition(":")
    ip = host if IPV4.fullmatch(host) else val("--ip")
    start = time.monotonic()
    simulate(TIMING["testssl_s_per_target"])
    with open(jsonfile, "w") as f:
        json.dump([dict(r, port=port) for r in ROWS], f)
    if logfile:
        with open(logfile, "w") as f:
            f.write("done\\n")
    note("testssl", start, [ip], os.path.basename(jsonfile), TIMING["testssl_s_per_target"])


if "--file" in ARGS:                                # testssl-mass: children, MAX_PARALLEL at a time
    gate = threading.Semaphore(int(os.environ["MAX_PARALLEL"]))
    todo = []
    for line in open(val("--file")).read().splitlines():
        tok = line.split(" ")
        todo.append((tok[-1], tok[tok.index("--jsonfile") + 1], tok[tok.index("--logfile") + 1]))

    def child(item):
        with gate:
            check(*item)

    threads = [threading.Thread(target=child, args=(item,)) for item in todo]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
else:
    check(ARGS[-1], val("--jsonfile"))
'''

_BODIES = {"nmap": _NMAP, "naabu": _NAABU, "httpx": _HTTPX, "nuclei": _NUCLEI, "testssl": _TESTSSL}


def write_tools(folder: Path, net: FakeNetwork) -> dict[str, str]:
    """The fake binaries and their data file (`net.json`) in `folder`; the tool_paths dict for a Guard."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "net.json").write_text(json.dumps(net.as_json()))
    paths = {}
    for name, body in _BODIES.items():
        path = folder / name
        path.write_text(f"#!{sys.executable} -I\n{_COMMON}{body}")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        paths[name] = str(path)
    return paths | {"testssl-mass": paths["testssl"]}


def fake_env(monkeypatch, log: Path, net_json: Path, scale: float) -> None:
    """What every fake process reads from its environment; FAKE_SCALE 0 sleeps nothing."""
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setenv("FAKE_NET", str(net_json))
    monkeypatch.setenv("FAKE_SCALE", str(scale))


@dataclass(frozen=True)
class Call:
    family: str
    start: float
    end: float
    ips: tuple[str, ...]
    tag: str
    sim: float


def read_fake_log(path: Path) -> list[Call]:
    calls = []
    for line in path.read_text().splitlines():
        family, start, end, ips, tag, sim = line.split(" ")
        calls.append(Call(family, float(start), float(end), tuple(ips.split(",")), tag, float(sim)))
    return calls
