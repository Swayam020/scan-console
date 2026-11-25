"""tests/fake_quickstart.py: a stand-in for `python -m scanengine.cli quickstart --json --site-per-network`.

The console's tests launch this script instead of the engine (P3-C2-25N: no test runs the real
engine; tests/conftest.py refuses any other engine argv). The launcher puts it in as argv[1]:
`python tests/fake_quickstart.py -m scanengine.cli quickstart --json …`, so the guard passes it and
the manager's engine-identity check (app.quickstart_launch.is_engine_argv) still sees
`-m scanengine.cli` in its cmdline. It drops that leading `-m scanengine.cli quickstart`, takes the
flags app.quickstart_launch.build_argv makes (any other flag: exit 2, no object) and prints exactly
one JSON object to stdout at exit, with the keys of the quickstart JSON contract
(docs/superpowers/specs/2026-11-24-quickstart-json.md) and R's 65ec382 §4.3, §4.4, §6.3. It reads
the network it "detects" from a file, imports nothing from scanengine.cli or the scope proposer and
touches no network. Everything it writes is under SCAN_SITES_DIR and SCAN_RUNS_DIR (both required:
either missing is exit 2, no object).

What it answers (P3 design §5.4 (a)-(g)):
- the network's site is `net-` + the first 10 hex of sha256("<cidr>|<mac>") (R §3 step 6);
- the token is the first 8 hex of sha256 over the bound values {site, cidr, gateway, deny, fragile}
  as sorted-key compact JSON (as scanengine/authorisation.py hashes them; no run id), so an
  unchanged network gives the same token and a changed one a new one;
- no `--i-am-authorised`, or a token that is not the current one: `ask` (rc 2) on the key site,
  whose folder (a site.yml load_site accepts, display name "Network <cidr>") it writes; no run
  folder. `asked_again` = the fields of the site's stored `.ack` that differ now (null: no `.ack`);
- the current token: `.ack` written, `SCAN_RUNS_DIR/<site>/<run_id>/` made (run.json running, two
  stages, engine.pid = this pid, one `sleep` tool as tests/fake_engine.py starts), then it waits
  for SIGINT (stopped, rc 1) unless FAKE_FINISH=1 (done, rc 0); at exit `status: ran`;
- covering sites (FAKE_QS_COVERED): a cover `ask` (site null, screen.token null, again null, one
  `cover` item per site in the given order, `cover_new` = the `--new-site` line). `--use-site NAME
  --i-am-authorised T` scans NAME only when it is listed, usable and T is its token, else the
  cover ask again; a plain `--i-am-authorised` answers the cover ask again (F8); with no covering
  site `--use-site` is answered as a plain call without a token. `--new-site` answers a plain ask on
  the key site (its `again` = the `--new-site` line with the held `--remove`), `--new-site
  --i-am-authorised T2` scans it. A key site whose `.ack` holds this CIDR (and the network has a
  MAC) is an exact match: a plain ask on it, naming the other covering sites ("also covers").

Env switches (set by the test's launcher):
  FAKE_QS_NET=FILE      JSON {"cidr", "gateway", "mac"}: the network it detects, read on every call
                        (absent: 192.0.2.0/24, gateway 192.0.2.1)
  FAKE_QS=MODE          ask (default) | choose: the host has a second network (198.51.100.0/24, or
                        203.0.113.0/24 when that is the first), so a call that removes neither
                        answers `choose` and one that removes one goes on with the other |
                        refused: a detection-time refusal, nothing written | none: no object at
                        all, exit 0 | garbled: a cut-off object, exit 2 | crash: a traceback, exit 1
                        (never `widened`: QSPN-WIDEN-2)
  FAKE_QS_WIDENED=CIDR  the key site's ask carries widened {was: [CIDR], now: cidr} and its line
  FAKE_QS_COVERED=JSON  covering sites, e.g. [{"site": "acme", "allow": "192.0.2.0/24"}]; optional
                        "display_name", "last_scan" (ISO time: one finished run folder with that
                        start) and "created" (ISO time; null = no created: key, so the item reads
                        the site.yml mtime, created_kind "modified"); folders made when missing
  FAKE_QS_CAP=1         the site cap: cover_new null, and `--new-site` is refused
  FAKE_QS_HOLD=FILE     wait until FILE exists before doing anything else
  FAKE_FINISH=1         a confirmed scan is done at once
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))    # the repo root, for scanengine

from scanengine.run import RunState, StageState, now_iso, private_mkdir, run_id_ok   # noqa: E402
from scanengine.site import NAME_RE                                                  # noqa: E402

ENGINE_PREFIX = ["-m", "scanengine.cli", "quickstart"]
DEFAULT_NET = {"cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "mac": "02:00:5e:00:00:01"}
SECOND_NETS = ("198.51.100.0/24", "203.0.113.0/24")
SECOND_MAC = "02:00:5e:00:00:02"
COVER_RUN_ID = "20261101_090000"            # the one run folder a covering site's last_scan gets
PROFILE = "standard"
STAGES = ("discover", "ports")
BOUND = ("site", "cidr", "gateway", "deny", "fragile")
CONTRACT_KEYS = ("status", "rc", "site", "profile", "site_created", "proposal", "choices", "asked_again",
                 "screen", "again", "acknowledged", "widened", "run_id", "run_dir", "report", "refusals",
                 "cover", "cover_new")
CREATED_RE = re.compile(r'^created: "(?P<at>[^"]+)"$', re.M)


def parse(argv):
    """The flags build_argv makes; any other is argparse's exit 2 with no object."""
    p = argparse.ArgumentParser(prog="fake quickstart")
    p.add_argument("--json", action="store_true", required=True)
    p.add_argument("--site-per-network", action="store_true", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--remove", action="append", default=[])
    choice = p.add_mutually_exclusive_group()
    choice.add_argument("--use-site")
    choice.add_argument("--new-site", action="store_true")
    p.add_argument("--i-am-authorised", dest="token")
    return p.parse_args(argv)


def answer(**fields) -> dict:
    obj = dict.fromkeys(CONTRACT_KEYS)
    obj.update(profile=PROFILE, site_created=False, refusals=[])
    obj.update(fields)
    return obj


def refused(line: str, **fields) -> dict:
    return answer(status="refused", rc=2, refusals=[f"scan: {line}"], **fields)


def line(remove: list[str], extra: str | None = None) -> str:
    """The `again` text a person would type: no --site, the held --remove set on every repeat."""
    text = "scan quickstart --site-per-network" + "".join(f" --remove {c}" for c in remove)
    return f"{text} {extra}" if extra else text


# --- the network ------------------------------------------------------------------------------

def read_net() -> dict:
    path = os.environ.get("FAKE_QS_NET")
    net = json.loads(Path(path).read_text()) if path else dict(DEFAULT_NET)
    return {"cidr": net["cidr"], "gateway": net.get("gateway"), "mac": net.get("mac") or ""}


def second_net(first: str) -> dict:
    cidr = next(c for c in SECOND_NETS if c != first)
    return {"cidr": cidr, "gateway": str(ipaddress.ip_network(cidr).network_address + 1), "mac": SECOND_MAC}


def network_item(net: dict) -> dict:
    n = ipaddress.ip_network(net["cidr"])
    scanner = n.network_address + (10 if n.num_addresses > 12 else 1)
    return {"cidr": net["cidr"], "iface": "eth0", "scanner_ip": str(scanner), "gateway_ip": net["gateway"],
            "gateway_mac": net["mac"] or None, "address_count": max(n.num_addresses - 3, 0),
            "no_gateway_reason": None if net["gateway"] else "no default route"}


def proposal(networks: list[dict], removed: list[dict]) -> dict:
    """The siteless proposal of R §6.1."""
    return {"site": None, "networks": [network_item(n) for n in networks],
            "removed": [network_item(n) for n in removed], "excluded": [], "notes": [],
            "discover_estimate_s": 30, "discover_estimate": "about 30 s", "written": False,
            "unchanged": False, "replaced": []}


def key_site(net: dict) -> str:
    return "net-" + hashlib.sha256(f"{net['cidr']}|{net['mac']}".encode()).hexdigest()[:10]


def binds_for(site: str | None, net: dict) -> dict:
    return {"site": site, "cidr": net["cidr"], "gateway": net["gateway"], "deny": [], "fragile": []}


def token_of(binds: dict) -> str:
    text = json.dumps(binds, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def bound_lines(binds: dict) -> list[str]:
    def shown(value):
        if isinstance(value, list):
            return ", ".join(value) or "none"
        return "none" if value is None else str(value)
    return [f"{key}: {shown(binds[key])}" for key in BOUND]


# --- sites ------------------------------------------------------------------------------------

def write_site(d: Path, name: str, display: str, allow: str, created: str | None) -> None:
    """A minimal site load_site accepts (siem none), its scope.allow, empty deny and fragile."""
    private_mkdir(d, exist_ok=True)
    text = (f"name: {name}\ndisplay_name: \"{display}\"\ntimezone: UTC\nsiem: {{type: none}}\n"
            f"nuclei_templates: ~/nuclei-templates\nreport: {{org: \"{display}\", footer: \"{display}\"}}\n")
    if created is not None:
        text += f'created: "{created}"\n'
    (d / "site.yml").write_text(text)
    (d / "scope.allow").write_text(f"{allow}\n")
    (d / "scope.deny").write_text("")
    (d / "scope.fragile").write_text("")


def ensure_key_site(sites: Path, site: str, net: dict) -> bool:
    """The key site's folder; True when this call made it."""
    d = sites / site
    if (d / "site.yml").is_file():
        return False
    write_site(d, site, f"Network {net['cidr']}", net["cidr"], now_iso())
    return True


def read_ack(site_dir: Path) -> dict | None:
    try:
        return json.loads((site_dir / ".ack").read_text())
    except (OSError, ValueError):
        return None


def asked_again(site_dir: Path, net: dict) -> list[str] | None:
    ack = read_ack(site_dir)
    if ack is None:
        return None
    return [key for key in ("cidr", "gateway") if ack.get(key) != net[key]]


def created_of(d: Path) -> tuple[str, str]:
    found = CREATED_RE.search((d / "site.yml").read_text())
    if found:
        return found["at"], "created"
    mtime = (d / "site.yml").stat().st_mtime
    return datetime.fromtimestamp(mtime).astimezone().isoformat(timespec="seconds"), "modified"


def last_scan_of(runs: Path, name: str) -> str | None:
    starts = []
    for run_json in (runs / name).glob("*/run.json"):
        try:
            starts.append(json.loads(run_json.read_text())["started"])
        except (OSError, ValueError, KeyError):
            continue
    return max(starts, key=datetime.fromisoformat) if starts else None


def covering(sites: Path, runs: Path, net: dict, remove: list[str]) -> list[dict]:
    """FAKE_QS_COVERED's sites as `cover` items, their folders made when missing."""
    raw = os.environ.get("FAKE_QS_COVERED")
    items = []
    for entry in json.loads(raw) if raw else []:
        name = entry["site"]
        if not NAME_RE.fullmatch(name):
            raise ValueError(f"FAKE_QS_COVERED: not a site name: {name!r}")
        d = sites / name
        if not (d / "site.yml").is_file():
            write_site(d, name, entry.get("display_name", f"Site {name}"), entry["allow"],
                       entry.get("created", now_iso()))
        if entry.get("last_scan") and not (runs / name / COVER_RUN_ID).exists():
            run_dir = runs / name / COVER_RUN_ID
            private_mkdir(run_dir)
            RunState(id=COVER_RUN_ID, range=entry["allow"], profile=PROFILE, started=entry["last_scan"],
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState(state="done") for s in STAGES}, state="done", site=name,
                     engagement=None, scope_sha256=None).save(run_dir)
        created, created_kind = created_of(d)
        allow = [ln.strip() for ln in (d / "scope.allow").read_text().splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        if allow == [net["cidr"]]:
            binds = binds_for(name, net)
            token = token_of(binds)
            use = {"again": line(remove, f"--use-site {name} --i-am-authorised {token}"),
                   "token": token, "binds": binds}
            why = None
        else:
            use = None
            why = (f"scope.allow {' '.join(allow) or '(empty)'} is not exactly {net['cidr']}: "
                   "this site cannot be used for this network")
        items.append({"site": name, "display_name": entry.get("display_name", f"Site {name}"),
                      "created": created, "created_kind": created_kind,
                      "last_scan": last_scan_of(runs, name), "why": why,
                      "scope": {"allow": allow, "deny_lines": 0, "fragile_lines": 0}, "use": use})
    return items


def cover_ask(items: list[dict], net: dict, remove: list[str], prop: dict, cap: bool) -> dict:
    """R §4.3: every covering site listed, each its own "use"; no single token."""
    lines = []
    for item in items:
        lines += [f"site {item['site']} ({item['display_name']}, created {item['created']}, last scan "
                  f"{item['last_scan'] or 'none'}) already covers this network",
                  f"its own scope applies as it stands: scope.allow {' '.join(item['scope']['allow'])}, "
                  "scope.deny 0 lines, scope.fragile 0 lines",
                  "nothing is written to it"]
        if item["use"] is not None:
            lines += bound_lines(item["use"]["binds"])
            lines += [f"site: {item['site']} (existing; its deny and fragile lines apply)",
                      f"token: {item['use']['token']}"]
        else:
            lines += [f"site: {item['site']}", item["why"]]
    new_line = line(remove, "--new-site")
    if not cap:
        lines.append(f"new site: make a new site for this network ({new_line})")
    lines.append("cancel: nothing is written")
    return answer(status="ask", rc=2, proposal=prop, cover=items,
                  cover_new=None if cap else {"again": new_line},
                  screen={"lines": lines, "binds": binds_for(None, net), "preset": PROFILE, "token": None})


def site_ask(site: str, sites: Path, net: dict, remove: list[str], prop: dict, *, created: bool,
             new_site: bool, also: list[dict] = (), existing: bool = False) -> dict:
    """The plain ask on one site: every bound value, then the token line."""
    binds = binds_for(site, net)
    token = token_of(binds)
    lines = bound_lines(binds)
    widened = None
    was = os.environ.get("FAKE_QS_WIDENED")
    if was and not existing:
        widened = {"was": [was], "now": net["cidr"]}
        lines.append(f"widened: was {was} now {net['cidr']}")
    if existing:
        lines.append(f"site: {site} (existing; its deny and fragile lines apply)")
    lines += [f"also covers this network, not used: {item['site']} ({' '.join(item['scope']['allow'])})"
              for item in also]
    lines.append(f"token: {token}")
    return answer(status="ask", rc=2, site=site, site_created=created, proposal=prop,
                  asked_again=asked_again(sites / site, net), widened=widened,
                  again=line(remove, "--new-site" if new_site else None),
                  screen={"lines": lines, "binds": binds, "preset": PROFILE, "token": token})


# --- the scan ---------------------------------------------------------------------------------

def scan(site: str, sites: Path, runs: Path, run_id: str, net: dict, prop: dict, created: bool) -> dict:
    """The confirmed call: the acknowledgement, the run folder, then fake_engine's wait."""
    stop = []
    if os.environ.get("FAKE_FINISH") != "1":
        # before the run folder exists: a stop sent the moment it appears still finds this handler
        signal.signal(signal.SIGINT, lambda *_: stop.append(True))
    ack = sites / site / ".ack"
    ack.write_text(json.dumps({"cidr": net["cidr"], "gateway": net["gateway"]}))
    run_dir = runs / site / run_id
    private_mkdir(run_dir)
    (run_dir / "engine.pid").write_text(f"{os.getpid()}\n")
    stages = {name: StageState() for name in STAGES}
    stages[STAGES[0]].state, stages[STAGES[0]].started = "running", now_iso()
    state = RunState(id=run_id, range=net["cidr"], profile=PROFILE, started=now_iso(),
                     scanner_ip=network_item(net)["scanner_ip"], privileged=False, stages=stages,
                     state="running", site=site, engagement=None, scope_sha256=None,
                     tools={"sleep": {"path": shutil.which("sleep") or "/bin/sleep",
                                      "version": None, "privileged": False}})
    state.save(run_dir)
    ran = dict(status="ran", site=site, site_created=created, proposal=prop, acknowledged=str(ack),
               run_id=run_id, run_dir=str(run_dir), report=None)
    if os.environ.get("FAKE_FINISH") == "1":
        state.state, state.finished = "done", now_iso()
        for stage in state.stages.values():
            stage.state = "done"
        state.save(run_dir)
        return answer(rc=0, **ran)
    # one tool-like child in its own session (pid == pgid), recorded as the guard records it
    tool = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    with open(run_dir / "tool-pgids", "a") as pgids:
        pgids.write(f"{tool.pid}\n")
    while not stop:
        time.sleep(0.1)
    try:
        os.killpg(tool.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    tool.wait()
    state.state, state.finished = "stopped", now_iso()
    for stage in state.stages.values():
        if stage.state == "running":
            stage.state, stage.reason = "stopped", "interrupted"
    state.save(run_dir)
    return answer(rc=1, **ran)


# --- the call ---------------------------------------------------------------------------------

def decide(args, sites: Path, runs: Path) -> dict:
    mode = os.environ.get("FAKE_QS", "ask")
    if not run_id_ok(args.run_id):
        return refused(f"not a run id: {args.run_id!r}")
    if mode == "refused":
        return refused("no network to propose (fake refusal)")
    first = read_net()
    proposed = [first, second_net(first["cidr"])] if mode == "choose" else [first]
    known = [n["cidr"] for n in proposed]
    for cidr in args.remove:
        if cidr not in known:
            return refused(f"--remove {cidr} is not a proposed network (proposed: {', '.join(known)})")
    networks = [n for n in proposed if n["cidr"] not in args.remove]
    removed = [n for n in proposed if n["cidr"] in args.remove]
    prop = proposal(networks, removed)
    if not networks:
        return refused("every proposed network was removed", proposal=prop)
    if len(networks) > 1:
        return answer(status="choose", rc=2, proposal=prop,
                      choices=[{"cidr": n["cidr"], "remove": [*args.remove, *(o["cidr"] for o in networks if o is not n)]}
                               for n in networks])
    net = networks[0]
    if any(runs.glob(f"*/{args.run_id}")):
        return refused(f"run {args.run_id} already exists", proposal=prop)

    items = covering(sites, runs, net, args.remove)
    cap = os.environ.get("FAKE_QS_CAP") == "1"
    site = key_site(net)
    ack = read_ack(sites / site)
    exact = bool(net["mac"]) and ack is not None and ack.get("cidr") == net["cidr"]
    token = args.token

    if args.new_site:
        if cap:
            return refused("too many sites for this network: " + ", ".join(i["site"] for i in items),
                           proposal=prop)
    elif args.use_site is not None and items:
        chosen = next((i for i in items if i["site"] == args.use_site and i["use"] is not None), None)
        if chosen is not None and token == chosen["use"]["token"]:
            return scan(chosen["site"], sites, runs, args.run_id, net, prop, created=False)
        return cover_ask(items, net, args.remove, prop, cap)
    elif args.use_site is not None:
        token = None                    # nothing covers the network now: a plain call, never a scan
    elif items and not exact:
        return cover_ask(items, net, args.remove, prop, cap)      # a plain token included (F8)

    created = ensure_key_site(sites, site, net)
    if token is not None and token == token_of(binds_for(site, net)):
        return scan(site, sites, runs, args.run_id, net, prop, created)
    also = items if (exact and not args.new_site) else []
    return site_ask(site, sites, net, args.remove, prop, created=created, new_site=args.new_site,
                    also=also, existing=bool(also))


def main(argv) -> int:
    if argv[:3] == ENGINE_PREFIX:
        argv = argv[3:]
    args = parse(argv)
    missing = [k for k in ("SCAN_RUNS_DIR", "SCAN_SITES_DIR") if not os.environ.get(k)]
    if missing:
        print(f"fake quickstart: {' and '.join(missing)} not set", file=sys.stderr)
        return 2
    hold = os.environ.get("FAKE_QS_HOLD")
    while hold and not os.path.exists(hold):
        time.sleep(0.05)
    mode = os.environ.get("FAKE_QS", "ask")
    if mode == "none":
        print("fake quickstart: no object (FAKE_QS=none)", file=sys.stderr)
        return 0
    if mode == "garbled":
        sys.stdout.write('{"status": "ask", "rc": 2, "scr')
        return 2
    if mode == "crash":
        raise RuntimeError("fake quickstart: crash (FAKE_QS=crash)")
    obj = decide(args, Path(os.environ["SCAN_SITES_DIR"]), Path(os.environ["SCAN_RUNS_DIR"]))
    print(json.dumps(obj), flush=True)
    return obj["rc"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
