"""tests/fake_quickstart.py: a stand-in for `python -m scanengine.cli quickstart --json --site-per-network`.

The console's tests launch this script instead of the engine (P3-C2-25N: no test runs the real
engine; tests/conftest.py refuses any other engine argv). The launcher puts it in as argv[1]:
`python tests/fake_quickstart.py -m scanengine.cli quickstart --json …`, so the guard passes it and
the manager's engine-identity check (app.quickstart_launch.is_engine_argv) still sees
`-m scanengine.cli` in its cmdline. It drops that leading `-m scanengine.cli quickstart`, takes the
flags app.quickstart_launch.build_argv makes (any other flag: exit 2, no object) and prints one JSON
object to stdout at exit, `json.dumps(out, indent=1)` as the engine does (not on the orphan exit, 97: no object).

The engine is the authority (pen ruling 1a): every shape here is copied from builder R's engine
(scan-console-qspn-build: scanengine/cli.py `cmd_quickstart`, `_site_per_network`, `_cover_ask`,
`_scan_site`; scanengine/sitekey.py; scanengine/sitecover.py; scanengine/authorisation.py `Snapshot`,
`screen`, `check_ack`). It imports nothing from scanengine.cli or the scope proposer and touches no
network: the network it "detects" comes from a file. Everything it writes is under SCAN_SITES_DIR
and SCAN_RUNS_DIR (both required: either missing is exit 2, no object).

What it models, as the engine does:
- detection first: `--remove` must be a proposed CIDR; two networks left = `choose` (`choices`);
  none = refused; a gateway known by address but not by MAC = refused (retry); a run id that
  exists under any site = refused; nothing written for any of these (`site` null);
- the key `net-` + 10 hex of sha256("<cidr>|<mac>" + "|<n>" for n >= 1) (sitekey.site_key), the
  lowest n whose site is absent or an orphan (never confirmed, no run folder) (`free_key`); a new
  key site starts with the template's scope.allow (192.0.2.0/24), which is nobody's scope, so its first
  scope write reports nothing in `proposal.replaced` (NEXT 102, as cmd_scope_propose does); its deny and
  fragile start as the fake's own HEADER, not the template's comment header (only the fake's
  holds_lines reads it: a draft the real engine made would be misjudged; no console code reads it);
- covering sites: every site folder whose scope.allow overlaps the network, except the template
  and orphan key sites. A managed one (engagements/*.yml) = refused naming it. Exactly one key
  site whose acknowledgement holds this CIDR and MAC = exact: a plain ask on it, the others named
  ("also covers"). Otherwise a cover `ask` listing every one (newest confirmation first, then by
  name), `screen` = {lines, binds: null, preset: null, token: null}, each item its own `use`
  (token and `again`) or a `why`; `cover_new` = the `--new-site` line, or null at the cap.
  No MAC = never exact: a confirmed key site comes back as a cover list on every repeat;
- the token: 8 hex of sha256 over sorted compact JSON of the Snapshot's bound values {cidr, site,
  gateway_mac, no_gateway_reason, deny, fragile, intensity, statement_sha256, version}, deny and
  fragile read from the site's own scope files, so a gateway-IP change with the same MAC keeps it
  and a scope.fragile edit changes it; `asked_again` = the engine's reason sentences ([] if none);
- the acknowledgement is the fake's own `.ack` (JSON), not the engine's authorisation.yml: no
  console code (app/) reads that file (25 Nov: only `authorisation.site_refusal`, which looks at the
  site's name and engagements/), so its format is never seen outside the fake;
- the confirm screen's lines in the engine's shapes ("  site:      <name>", last "  token: <t>");
  a token that is the current one: the acknowledgement (`.ack`), `SCAN_RUNS_DIR/<site>/<run_id>/`
  (run.json running, the real twelve stages, engine.pid = this pid, one `sleep` tool as tests/fake_engine.py
  starts), then it waits for SIGINT (stopped, rc 1) unless FAKE_FINISH=1 (done, rc 0): `ran`.

Env switches (set by the test's launcher):
  FAKE_QS_NET=FILE      JSON {"cidr", "gateway", "mac"} read on every call (absent: 192.0.2.0/24,
                        gateway 192.0.2.1). "gateway": null = no gateway (no MAC: a CIDR-only key);
                        a gateway with "mac": "" = half a read (refused, retry)
  FAKE_QS=MODE          ask (default) | choose: the host has a second network (198.51.100.0/24, or
                        203.0.113.0/24 when that is the first) on eth1 with no gateway (the default
                        route leads through eth0: propose's note), so a call that removes neither
                        answers `choose` and one that removes one goes on with the other |
                        managed: a managed site (`client-managed`) covers the network, so the call
                        is refused after the choice, naming it | refused: no network to propose (a
                        siteless proposal of nothing, one public interface excluded), nothing written | none: no object at all, exit 0 | garbled: a cut-off
                        object, exit 2 | crash: a traceback, exit 1 (never `widened`: QSPN-WIDEN-2)
  FAKE_QS_WIDENED=CIDR[,CIDR…]  plants these lines into the key site's scope.allow once, so the next
                        scope write really rewrites it: when any is inside the network, that call
                        shows `widened` {was: [every planted line], now: cidr}
                        and its line; with a token it is the ONE-STOP (below), never `ran`
  FAKE_QS_ONESTOP=1     the first confirm whose token matches answers `ask` again with the same token
                        and asked_again ["this call changed the scope: confirm this screen again"],
                        no run folder; the next confirm scans (the engine's ONE-STOP: a call whose
                        own writes changed scope bytes never accepts a token)
  FAKE_QS_COVERED=JSON  sites to plant before the call, e.g. [{"site": "acme", "allow": "192.0.2.0/24"}];
                        optional "display_name", "last_scan" (ISO time: one finished run folder
                        with that start), "created" (ISO time; null = no created: key, so the item
                        reads the site.yml mtime, created_kind "modified"), "managed": true,
                        "deny"/"fragile" (lists of CIDRs for its scope files). A new key site
                        copies every covering site's lines (`  copied:` lines, in binds); a site
                        that holds lines another covering site lacks gets `  warning:` lines
  FAKE_QS_CAP=1         every key n is taken: cover_new null, and a call that must make a site is refused
  FAKE_QS_HOLD=FILE     wait until FILE exists before doing anything else (the orphan watch alone starts first)
  FAKE_WATCH_READY=FILE touch FILE once the orphan watch is on (tests/fake_engine.py, NEXT 384(a): orphaned,
                        the fake kills its tools and exits 97)
  FAKE_FINISH=1         a confirmed scan is done at once
  FAKE_STAGE_FILES=DIR  with FAKE_GATE=FILE: a confirmed scan runs and stops as tests/fake_engine.py's
                        staged mode does (NEXT 254), over the real twelve stages; done also writes
                        the fake report.html (as FAKE_FINISH)
  FAKE_RUN_S=SEC        (item 6) a confirmed scan not stopped is done by itself after SEC (off by default)
  FAKE_SIGINT_LOG=FILE  append one `sigint` line to FILE per SIGINT, before acting on it (diagnostic
                        only: the stop pins count signals at the sender)
  FAKE_IGNORE_SIGINT=1  a confirmed scan ignores SIGINT, so only the console's forced kill stops it
                        (tests/fake_engine.py's meaning)
  FAKE_LATE_HANDLER=SEC a confirmed scan makes its folder and run.json `running` with no stage
                        started, waits SEC, then installs its SIGINT handler and starts the first
                        stage (the engine's own order: folder, then handler, then stages; I-2)
  FAKE_QS_RUN_HOLD=FILE
                        a confirmed scan makes its folder and engine.pid, then waits until FILE
                        exists before it writes run.json (NEXT 530: the window in which the state
                        route says phase "running" while its run card is still null)
  FAKE_LEAVE_TOOL=1     on SIGINT exit at once, no object printed, the tool group left alive and
                        recorded in tool-pgids, run.json still `running`
  FAKE_POST_STAGE=STAGE:SEC[,STAGE:SEC…]  on SIGINT kill the tool, then each step as
                        tests/fake_engine.py's (`between`: no stage running), then write state
                        `stopped`, answer `ran` (the post-scan stages and the gaps between them)
  FAKE_DONE_ON_SIGINT=1 on SIGINT kill the tool, finish: every stage and the run `done`, answer `ran`
                        with rc 0 (a scan that finished while it was being stopped)
  FAKE_ESTIMATE_S=SEC   the first stage's counts carry `estimate_s` SEC (tests/fake_engine.py's meaning)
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

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))    # the repo root, for scanengine

from scanengine.estimate import duration_text, estimate                               # noqa: E402
from scanengine import prestart                                                       # noqa: E402
from scanengine.intensity import DEFAULT_INTENSITY, KEYS, resolve_intensity           # noqa: E402
from scanengine.run import RunState, StageState, now_iso, private_mkdir, run_id_ok    # noqa: E402
from scanengine.scope import load_cidrs                                               # noqa: E402
from scanengine.site import NAME_RE                                                   # noqa: E402
from scanengine.text import plural                                                    # noqa: E402
from fake_engine import estimate_counts, post_steps, run_staged, spawn_own, watch_parent   # noqa: E402  (tests/)

ENGINE_PREFIX = ["-m", "scanengine.cli", "quickstart"]
DEFAULT_NET = {"cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "mac": "02:00:5e:00:00:01"}
SECOND_NETS = ("198.51.100.0/24", "203.0.113.0/24")
SECOND_MAC = "02:00:5e:00:00:02"
MANAGED_SITE = "client-managed"
COVER_RUN_ID = "20261101_090000"            # the one run folder a planted site's last_scan gets
PROFILE = "standard"                        # cli.QUICKSTART_PROFILE
# Swayam 29 Nov 16:03: a real run plans every stage from its first save (scanengine/cli.py: the scan stages of the profile,
# then vulns, analyse and the post stages, each queued); the fake plans the real twelve, in the engine's order
STAGES = ("discover", "ports", "versions", "smb", "web", "login", "tls", "ssh", "fragile", "wazuh", "vulns", "analyse", "analyst",
          "report")
MAX_N = 9                                   # sitekey.MAX_N
TEMPLATE_SITE = "example"
ACK_FILE = ".ack"                           # the fake's acknowledgement (the engine's is authorisation.yml)
ACK_VERSION = 2
KEY_RE = re.compile(r"net-[0-9a-f]{10}")
NG_NO_ROUTE = "no-default-route"
# the engine's words (scanengine/authorisation.py, scanengine/cli.py), so the screens read the same
STATEMENT = ("I am authorised by the owner of these networks to scan them, and I accept that a "
             "scan can slow or wake devices on them.")
AUTO_FRAGILE_LINE = ("devices the scan itself finds fragile are added as fragile at run time: "
                     "they are not part of this acknowledgement")
NOT_ACKNOWLEDGED = ("this network is not acknowledged (or its gateway changed): "
                    "run scan quickstart or scan site authorise")
GATEWAY_RETRY = "gateway not in the neighbour table yet: retry in a moment"
MANAGED = "a managed site: use its engagement"
REACK = "acknowledge again (scan site authorise)"
NO_GATEWAY_LINE = "no gateway recorded: a move is detected by the address range only"
TOKEN_MISMATCH = "the token does not match: the screen changed"
QUICKSTART_STOPPED = "no acknowledgement written; nothing scanned"
ONE_NETWORK = "one network per scan for now: drop the others with --remove CIDR"   # onboarding.ONE_NETWORK
ONE_STOP = "this call changed the scope: confirm this screen again"
NO_NETWORK = "no network to propose: connect this machine to the network you want to scan"   # onboarding
NG_OTHER_IFACE = "route-on-other-interface"
NO_NETWORK_EXCLUDED = [{"interface": "eth0 203.0.113.10/24",
                        "reason": "public address: external scans use their own path"}]
PROPOSED_MARK = "# written by scan scope propose"            # onboarding.PROPOSED_MARK: a scope.allow ours
PROPOSED_NOTE = ("# This machine's own network, as scan scope propose found it. One CIDR per line; '#' starts\n"
                 "# a comment. Deny beats allow. To keep a hand edit, delete the first line: scan scope\n"
                 "# propose --write then refuses this file without --replace.\n")
REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_ALLOW = REPO_ROOT / "sites" / TEMPLATE_SITE / "scope.allow"
# the fake's deny/fragile header; the engine's is the template's comment header. Only the fake's own
# holds_lines reads it, so a draft the real engine made is misjudged by the fake (it holds "lines");
# no test feeds engine-made sites to the fake and no console code (app/) depends on it (NIT-3)
HEADER = "# one CIDR per line\n"
LABEL = "# from site "                      # sitekey.LABEL: precedes every line copied from a covering site
WIDENED_MARK = ".fake-widened"              # FAKE_QS_WIDENED planted its narrower allow here once
ONESTOP_MARK = ".fake-onestop"              # FAKE_QS_ONESTOP stopped one confirm here


class Stop(Exception):
    """A refusal: `refused` (or, with `status` set first, an ask/choose), rc 2."""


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


def new_out() -> dict:
    """The engine's object, key for key (cmd_quickstart, flag mode)."""
    return {"status": "refused", "site": None, "profile": PROFILE, "site_created": False, "proposal": None,
            "choices": [], "asked_again": [], "screen": None, "again": None, "acknowledged": None,
            "widened": None, "run_id": None, "run_dir": None, "report": None, "cover": None,
            "cover_new": None}


class Call:
    def __init__(self, args, sites: Path, runs: Path):
        self.args, self.sites, self.runs = args, sites, runs
        self.out = new_out()
        self.refusals: list[str] = []

    def refuse(self, line: str) -> int:
        self.refusals.append(line)
        return 2

    def line(self, *, new_site=None, use_site=None) -> str:
        """cli._quickstart_line: the line that repeats this call, the held --remove set each once."""
        parts = ["scan", "quickstart", "--site-per-network"]
        for cidr in dict.fromkeys(self.args.remove):
            parts += ["--remove", cidr]
        if self.args.new_site if new_site is None else new_site:
            parts.append("--new-site")
        use = self.args.use_site if use_site is None else use_site
        if use:
            parts += ["--use-site", use]
        return " ".join(parts)

    # --- the call ------------------------------------------------------------------------------

    def run(self) -> int:
        args, mode = self.args, os.environ.get("FAKE_QS", "ask")
        if not run_id_ok(args.run_id):
            return self.refuse(f"quickstart: --run-id {args.run_id!r} is not a run id; nothing written")
        if mode == "refused":                     # no network: a siteless proposal of nothing (the engine's)
            self.out["proposal"] = proposal([], [], site=None, excluded=NO_NETWORK_EXCLUDED)
            return self.refuse(f"scope propose: {NO_NETWORK}")
        first = read_net()
        proposed = [first, second_net(first)] if mode == "choose" else [first]
        known = [n["cidr"] for n in proposed]
        for cidr in args.remove:
            if cidr not in known:
                return self.refuse(f"scope propose: --remove {cidr} is not in the proposal "
                                   f"({', '.join(known)}); nothing written")
        networks = [n for n in proposed if n["cidr"] not in args.remove]
        self.proposed = proposed
        self.out["proposal"] = proposal(proposed, args.remove, site=None)
        if not networks:
            return self.refuse("scope propose: every proposed network was removed: no network to write")
        if len(networks) > 1:
            for keep in networks:
                others = [n["cidr"] for n in networks if n is not keep]
                self.out["choices"].append({"cidr": keep["cidr"],
                                            "remove": list(dict.fromkeys([*args.remove, *others]))})
            self.out["status"] = "choose"
            return self.refuse(f"scope propose: {ONE_NETWORK}")
        (net,) = networks
        if net["gateway"] is not None and not net["mac"]:
            return self.refuse(f"quickstart: {GATEWAY_RETRY}")
        taken = sorted(self.runs.glob(f"*/{args.run_id}"))
        if taken:
            return self.refuse(f"quickstart: run {args.run_id} already exists under {taken[0].parent}; "
                               "nothing written")
        plant(self.sites, self.runs, net, mode)
        items = covering_sites(self.sites, self.runs, net)
        kind, chosen = select(items)
        if args.new_site:            # the user chose a new site: other coverers ignored, a managed one is not
            managed = sorted(i["site"] for i in items if i["managed"])
            kind, chosen = ("refused", (managed[0], "a managed site covers this network")) \
                if managed else ("none", None)
        if kind == "refused":
            self.out["site"] = chosen[0]
            return self.refuse(f"quickstart: {chosen[1]}; nothing written")
        if kind == "list":
            return self.cover_ask(net, chosen)
        if kind == "exact":
            winner, others = chosen
            also = tuple(line for i in others for line in (
                f"  also covers this network, not used: {i['site']} ({', '.join(i['allow']) or 'unreadable'})",
                *warning(i, set(winner["deny"]), set(winner["fragile"]))))
            return self.scan_site(net, winner["site"], write_scope=False, extra=also)
        key = free_key(self.sites, self.runs, net)
        if key is None:
            return self.refuse(f"quickstart: too many sites for this network ({MAX_N + 1} keys are in use); "
                               "nothing written")
        created = not (self.sites / key).exists()
        if created:
            write_site(self.sites / key, key, f"Network {net['cidr']}", None, now_iso())   # the template's allow
            self.out["site_created"] = True
        return self.scan_site(net, key, write_scope=True, cover_items=items)

    def cover_ask(self, net: dict, items: list[dict]) -> int:
        """cli._cover_ask: every covering site listed with its own use and token; no single token."""
        base = self.line(new_site=False, use_site="")
        cover, lines, reasons, tokens = [], [], [], {}
        for it in items:
            when = it["created"][:16].replace("T", " ") + (" (modified)" if it["created_kind"] == "modified" else "")
            scan = it["last_scan"][:16].replace("T", " ") if it["last_scan"] else "none"
            lines += [f"site {it['site']} ({it['display_name']}, created {when}, last scan {scan}) already covers "
                      "this network",
                      f"  its own scope applies as it stands: scope.allow {', '.join(it['allow']) or 'unreadable'}, "
                      f"scope.deny {plural(it['deny_lines'], 'line')}, scope.fragile {plural(it['fragile_lines'], 'line')}",
                      "  nothing is written to it"]
            use = None
            if it["why"] is None:
                binds, preset = snapshot(self.sites / it["site"], it["site"], net)
                token = token_of(binds)
                lines += screen(it["site"], net, binds, preset)
                tokens[it["site"]] = token
                use = {"again": f"{base} --use-site {it['site']} --i-am-authorised {token}",
                       "token": token, "binds": binds}
                reasons += [f"{it['site']}: {p}" for p in check_ack(self.sites / it["site"], binds) or []]
            else:
                lines.append(f"  cannot be used: {it['why']}")
            cover.append({"site": it["site"], "display_name": it["display_name"], "created": it["created"],
                          "created_kind": it["created_kind"], "last_scan": it["last_scan"], "why": it["why"],
                          "scope": {"allow": list(it["allow"]), "deny_lines": it["deny_lines"],
                                    "fragile_lines": it["fragile_lines"]}, "use": use})
        args = self.args
        if args.use_site is not None and tokens.get(args.use_site) is not None and args.token == tokens[args.use_site]:
            return self.scan_site(net, args.use_site, write_scope=False)
        can_make = free_key(self.sites, self.runs, net) is not None
        lines.append(f"new site: a new site for this network: {base} --new-site" if can_make else
                     "no more sites can be made for this network: use one of the sites above "
                     "(scan run --site <name>), or remove an old site")
        lines.append("cancel: do nothing; nothing has been written")
        self.out.update(status="ask", cover=cover, cover_new={"again": f"{base} --new-site"} if can_make else None,
                        asked_again=list(reasons), again=None,
                        screen={"lines": lines, "binds": None, "preset": None, "token": None})
        return self.refuse(f"quickstart: {len(items)} site(s) already cover this network: choose one, or make a "
                           "new site; nothing scanned")

    def scan_site(self, net: dict, name: str, *, write_scope: bool, extra: tuple[str, ...] = (),
                  cover_items=()) -> int:
        """cli._scan_site (R e95b7fe): scope written only for a site we made; ALWAYS the screen, and a
        scan only on that screen's own token, by a call whose own writes changed no scope bytes."""
        self.out["site"] = name
        d = self.sites / name
        wrote = False
        held = []
        if write_scope:
            widen = os.environ.get("FAKE_QS_WIDENED")
            if widen and not (d / WIDENED_MARK).exists():      # plant the narrower allow once: a real rewrite
                (d / "scope.allow").write_text(allow_text(widen.split(",")))
                (d / WIDENED_MARK).write_text("")
            before = scope_bytes(d)
            if not holds_lines(d):
                # QSPN-COVER-SCOPE-25N / QSPN-DRAFT-25N: a site with no deny or fragile lines of its own
                # starts with every covering site's lines, each labelled with its source
                union = {"scope.deny": {}, "scope.fragile": {}}
                for it in cover_items:
                    for fname, cidrs in (("scope.deny", it["deny"]), ("scope.fragile", it["fragile"])):
                        for cidr in cidrs:
                            union[fname].setdefault(cidr, []).append(it["site"])
                write_union(d, union)
                extra = (*extra, *(f"  copied:    {kind} {cidr} (from site {', '.join(sorted(set(src)))})"
                                   for kind, fname in (("deny", "scope.deny"), ("fragile", "scope.fragile"))
                                   for cidr, src in sorted(union[fname].items(),
                                                           key=lambda kv: ipaddress.IPv4Network(kv[0]))))
            allow = d / "scope.allow"
            try:
                old = load_cidrs(allow)
            except ValueError:
                old = []
            if allow.read_bytes() == TEMPLATE_ALLOW.read_bytes():
                old = []                    # NEXT 102: the template's own line is nobody's scope, as cli.cmd_scope_propose
            # cli.cmd_scope_propose: `replaced` is the whole old list unless it was just this network
            held = [str(n) for n in old] if [str(n) for n in old] != [net["cidr"]] else []
            if allow.read_bytes() != allow_text([net["cidr"]]).encode():   # scope propose --write: one network
                allow.write_text(allow_text([net["cidr"]]))
            self.out["proposal"] = proposal(self.proposed, self.args.remove, site=name,
                                            written=allow.read_bytes() != before[0], replaced=held)
            own = {f: set(canon(load_cidrs(d / f))) for f in ("scope.deny", "scope.fragile")}
            extra = (*extra, *(line for it in cover_items
                               for line in warning(it, own["scope.deny"], own["scope.fragile"])))
            wrote = scope_bytes(d) != before
        binds, preset = snapshot(d, name, net)
        reasons = check_ack(d, binds) or []
        new = ipaddress.IPv4Network(net["cidr"])
        # R: once any held line is inside the new network, every held line is named
        was = held if any(ipaddress.IPv4Network(h).subnet_of(new) and ipaddress.IPv4Network(h) != new
                      for h in held) else []
        if was:                                                   # QSPN-WIDEN-2: ONE screen, never a status
            extra = (*extra, f"  widened:   scope.allow held {', '.join(was)} and now holds all of {new}")
            self.out["widened"] = {"was": was, "now": str(new)}
        if (not wrote and os.environ.get("FAKE_QS_ONESTOP") == "1" and self.args.token == token_of(binds)
                and not (d / ONESTOP_MARK).exists()):
            (d / ONESTOP_MARK).write_text("")                     # the first matching confirm only
            wrote = True
        if wrote and self.args.token:
            reasons.append(ONE_STOP)
        self.out["asked_again"] = list(reasons)
        token = None if wrote else self.args.token
        lines = screen(name, net, binds, preset)
        lines = [*lines[:-1], *extra, lines[-1]]
        token_now = token_of(binds)
        self.out["screen"] = {"lines": lines, "binds": binds, "preset": preset,
                              "token": token_now if token != token_now else None}
        if token != token_now:
            self.out["status"], self.out["again"] = "ask", self.line()
            if token is None:
                return self.refuse(f"quickstart: {QUICKSTART_STOPPED}; to acknowledge this network and scan it, "
                                   f"run {self.line()} --i-am-authorised {token_now}")
            return self.refuse(f"quickstart: {TOKEN_MISMATCH}; {QUICKSTART_STOPPED}. To acknowledge the screen "
                               f"above, run {self.line()} --i-am-authorised {token_now}")
        ack = acknowledge(d, name, binds)
        self.out["acknowledged"] = str(ack)
        return self.run_scan(net, name)

    def run_scan(self, net: dict, site: str) -> int:
        """The run folder, then fake_engine's wait for the stop."""
        stop = []
        sigint_log = os.environ.get("FAKE_SIGINT_LOG")

        def on_sigint(*_):
            if sigint_log:
                with open(sigint_log, "a") as log:
                    log.write("sigint\n")
            if os.environ.get("FAKE_LEAVE_TOOL") == "1":
                os._exit(1)                 # no object, the tool left running, run.json `running`
            if os.environ.get("FAKE_IGNORE_SIGINT") != "1":
                stop.append(True)

        late = os.environ.get("FAKE_LATE_HANDLER")
        finish = os.environ.get("FAKE_FINISH") == "1"
        if not finish and late is None:
            # earlier than the engine, which makes its folder first and installs its handler just
            # before its first stage (cli.py:627): either way no stage starts before the handler, so
            # a stop sent once a stage reads `started` finds it; FAKE_LATE_HANDLER is that order
            signal.signal(signal.SIGINT, on_sigint)
        run_id = self.args.run_id
        run_dir = self.runs / site / run_id
        private_mkdir(run_dir)
        (run_dir / "engine.pid").write_text(f"{os.getpid()}\n")
        stages = {name: StageState() for name in STAGES}
        state = RunState(id=run_id, range=net["cidr"], profile=PROFILE, started=now_iso(),
                         scanner_ip=network_item(net)["scanner_ip"], privileged=False, stages=stages,
                         state="running", site=site, engagement=None, scope_sha256=None,
                         tools={"sleep": {"path": shutil.which("sleep") or "/bin/sleep",
                                          "version": None, "privileged": False}})
        if late is not None:
            state.save(run_dir)                            # `running`, no stage started yet
            time.sleep(float(late))
            if not finish:
                signal.signal(signal.SIGINT, on_sigint)
        run_hold = os.environ.get("FAKE_QS_RUN_HOLD")
        while run_hold and not os.path.exists(run_hold):
            time.sleep(0.05)                               # NEXT 530: folder + engine.pid, no run.json yet
        stages[STAGES[0]].state, stages[STAGES[0]].started = "running", now_iso()
        stages[STAGES[0]].counts.update(estimate_counts())
        state.save(run_dir)
        self.out.update(status="ran", run_id=run_id, run_dir=str(run_dir), report=None)
        if finish:
            state.state, state.finished = "done", now_iso()
            for stage in state.stages.values():
                stage.state = "done"
            state.save(run_dir)
            report = run_dir / "report.html"
            report.write_text("<!doctype html><title>fake report</title>\n")
            self.out["report"] = str(report)
            return 0
        # one tool-like child in its own session (pid == pgid), recorded as the guard records it
        tool = spawn_own(["sleep", "300"])
        with open(run_dir / "tool-pgids", "a") as pgids:
            pgids.write(f"{tool.pid}\n")
        staged = os.environ.get("FAKE_STAGE_FILES")
        if staged is not None:              # NEXT 254: tests/fake_engine.py's staged run and stop
            def kill_tool():
                try:
                    os.killpg(tool.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                tool.wait()
            rc = run_staged(state, run_dir, Path(staged), Path(os.environ["FAKE_GATE"]), kill_tool,
                            stopped=lambda: bool(stop))
            if rc == 0:
                report = run_dir / "report.html"
                report.write_text("<!doctype html><title>fake report</title>\n")
                self.out["report"] = str(report)
            return rc
        # FAKE_RUN_S (item 6, test only, off by default): a confirmed scan that is not stopped finishes by itself after SEC
        run_s = os.environ.get("FAKE_RUN_S")
        deadline = time.monotonic() + float(run_s) if run_s else None
        while not stop:
            if deadline is not None and time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        try:
            os.killpg(tool.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        tool.wait()
        if deadline is not None and not stop:
            state.state, state.finished = "done", now_iso()
            for stage in state.stages.values():
                stage.state = "done"
            state.save(run_dir)
            report = run_dir / "report.html"
            report.write_text("<!doctype html><title>fake report</title>\n")
            self.out["report"] = str(report)
            return 0
        if os.environ.get("FAKE_DONE_ON_SIGINT") == "1":
            state.state, state.finished = "done", now_iso()
            for stage in state.stages.values():
                stage.state = "done"
            state.save(run_dir)
            return 0
        post_stage = os.environ.get("FAKE_POST_STAGE")
        if post_stage is not None:
            for stage in state.stages.values():
                if stage.state == "running":
                    stage.state, stage.reason = "stopped", "interrupted"
            post_steps(state, run_dir, post_stage)
        state.state, state.finished = "stopped", now_iso()
        for stage in state.stages.values():
            if stage.state == "running":
                stage.state, stage.reason = "stopped", "interrupted"
            elif stage.state == "queued":             # as the engine's pipeline marks a stage after a stop
                stage.state, stage.reason = "stopped", "run stopped before this stage"
        state.save(run_dir)
        return 1


# --- the network ------------------------------------------------------------------------------

def read_net() -> dict:
    path = os.environ.get("FAKE_QS_NET")
    net = json.loads(Path(path).read_text()) if path else dict(DEFAULT_NET)
    gateway = net.get("gateway")
    return {"cidr": str(ipaddress.IPv4Network(net["cidr"])), "gateway": gateway,
            "mac": (net.get("mac") or "").lower() if gateway else "", "iface": "eth0",
            "reason": None if gateway else NG_NO_ROUTE, "note": None}


def second_net(first: dict) -> dict:
    """The host's second network as the engine reads it: on eth1, no gateway, because the default
    route leads through the first network's interface (with propose's note saying so)."""
    cidr = next(c for c in SECOND_NETS if c != first["cidr"])
    if first["gateway"] is None:
        return {"cidr": cidr, "gateway": None, "mac": "", "iface": "eth1", "reason": NG_NO_ROUTE, "note": None}
    note = (f"the default route ({first['gateway']} on {first['iface']}) does not lead through eth1: no gateway "
            f"recorded for {cidr} (a move is detected by the address range only)")
    return {"cidr": cidr, "gateway": None, "mac": "", "iface": "eth1", "reason": NG_OTHER_IFACE, "note": note}


def network_item(net: dict) -> dict:
    """scopeprop.Network as the siteless proposal prints it."""
    n = ipaddress.ip_network(net["cidr"])
    scanner = n.network_address + (10 if n.num_addresses > 12 else 1)
    return {"cidr": net["cidr"], "iface": net["iface"], "scanner_ip": str(scanner), "gateway_ip": net["gateway"],
            "gateway_mac": net["mac"] or None, "address_count": max(n.num_addresses - 3, 0),
            "no_gateway_reason": None if net["mac"] else net["reason"]}


def discover_text(networks: list[dict]) -> tuple[int | None, str]:
    """The discover estimate over every network (the siteless proposal sums them)."""
    resolved, _ = resolve_intensity(DEFAULT_INTENSITY)
    seconds = estimate("discover", {"targets": sum(network_item(n)["address_count"] for n in networks)}, resolved)
    return seconds, duration_text(seconds) if seconds is not None else "unknown"


def proposal(proposed: list[dict], remove: list[str], *, site: str | None, written: bool = False,
             replaced: list[str] = (), excluded: list[dict] = ()) -> dict:
    """cli._siteless_proposal (site null), or the propose object of the key site's scope write."""
    networks = [n for n in proposed if n["cidr"] not in remove]
    seconds, text = discover_text(networks)
    return {"site": site, "networks": [network_item(n) for n in networks],
            "removed": [n["cidr"] for n in proposed if n["cidr"] in remove], "excluded": list(excluded),
            "notes": [n["note"] for n in proposed if n["note"]] + ([ONE_NETWORK] if len(networks) > 1 else []),
            "discover_estimate_s": seconds,
            "discover_estimate": text,
            # NEXT 272: the engine's own ports bound (no site's deny here: the fake's sites start without one; no naabu)
            **prestart.ports_bound([(m["cidr"], m["scanner_ip"], m["address_count"]) for m in map(network_item, networks)],
                                   deny=(), intensity=DEFAULT_INTENSITY, ports_extra=(), site_rules=None, naabu=False),
            "written": written, "unchanged": site is not None and not written,
            "replaced": list(replaced)}


# --- keys, sites, the acknowledgement ----------------------------------------------------------

def site_key(cidr: str, mac: str, n: int = 0) -> str:
    """sitekey.site_key: `net-` + 10 hex of sha256("<cidr>|<mac>" + "|<n>" for n >= 1)."""
    cidr = str(ipaddress.IPv4Network(cidr))
    text = f"{cidr}|{(mac or '').lower()}" + (f"|{n}" if n else "")
    return "net-" + hashlib.sha256(text.encode()).hexdigest()[:10]


def site_state(sites: Path, runs: Path, name: str) -> str:
    """sitekey.site_state, minus the allow-file check: absent, orphan (never confirmed), in_use."""
    d = sites / name
    if not d.is_dir():
        return "in_use" if (runs / name).exists() else "absent"
    if (d / ACK_FILE).exists() or (runs / name).exists():
        return "in_use"
    if (d / "engagements").is_dir() and any((d / "engagements").glob("*.yml")):
        return "in_use"
    allow = d / "scope.allow"
    if not (allow.is_file() and ours_to_rewrite(allow)):
        return "in_use"
    return "orphan"


def ours_to_rewrite(allow: Path) -> bool:
    """onboarding._ours_to_rewrite: empty, the template's own copy, or first line PROPOSED_MARK."""
    data = allow.read_bytes()
    if not data.strip() or (TEMPLATE_ALLOW.is_file() and data == TEMPLATE_ALLOW.read_bytes()):
        return True
    return data.decode(errors="replace").splitlines()[0].strip() == PROPOSED_MARK


def allow_text(cidrs) -> str:
    """scope.allow as scope propose --write leaves it: marked ours, then the network."""
    return f"{PROPOSED_MARK}\n{PROPOSED_NOTE}" + "".join(f"{c}\n" for c in cidrs)


def free_key(sites: Path, runs: Path, net: dict) -> str | None:
    if os.environ.get("FAKE_QS_CAP") == "1":
        return None
    for n in range(MAX_N + 1):
        key = site_key(net["cidr"], net["mac"], n)
        if site_state(sites, runs, key) != "in_use":
            return key
    return None


def write_site(d: Path, name: str, display: str, allow: str | None, created: str | None) -> None:
    """A minimal site load_site accepts (siem none), its scope.allow, deny and fragile with no lines.
    `allow` None = the template's own scope.allow, byte for byte, as onboarding.new_site copies it for a
    key site (so its first scope write replaces the template's 192.0.2.0/24)."""
    private_mkdir(d, exist_ok=True)
    cfg = {"name": name, "display_name": display, "timezone": "UTC", "siem": {"type": "none"},
           "nuclei_templates": "~/nuclei-templates", "report": {"org": display, "footer": display}}
    if created is not None:
        cfg["created"] = created
    (d / "site.yml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    if allow is None:
        (d / "scope.allow").write_bytes(TEMPLATE_ALLOW.read_bytes())
    else:
        (d / "scope.allow").write_text(f"{allow}\n" if allow else "")
    (d / "scope.deny").write_text(HEADER)
    (d / "scope.fragile").write_text(HEADER)


def plant(sites: Path, runs: Path, net: dict, mode: str) -> None:
    """FAKE_QS_COVERED's sites (and FAKE_QS=managed's), made when missing."""
    raw = os.environ.get("FAKE_QS_COVERED")
    entries = json.loads(raw) if raw else []
    if mode == "managed":
        entries.append({"site": MANAGED_SITE, "allow": net["cidr"], "managed": True})
    for entry in entries:
        name = entry["site"]
        if not NAME_RE.fullmatch(name):
            raise ValueError(f"FAKE_QS_COVERED: not a site name: {name!r}")
        d = sites / name
        if not (d / "site.yml").is_file():
            write_site(d, name, entry.get("display_name", f"Site {name}"), entry["allow"],
                       entry.get("created", now_iso()))
            for fname, key in (("scope.deny", "deny"), ("scope.fragile", "fragile")):
                if entry.get(key):
                    (d / fname).write_text(HEADER + "".join(f"{c}\n" for c in entry[key]))
            if entry.get("managed"):
                (d / "engagements").mkdir()
                (d / "engagements" / "approval.yml").write_text("id: approval\n")
        if entry.get("last_scan") and not (runs / name / COVER_RUN_ID).exists():
            run_dir = runs / name / COVER_RUN_ID
            private_mkdir(run_dir)
            RunState(id=COVER_RUN_ID, range=entry["allow"], profile=PROFILE, started=entry["last_scan"],
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState(state="done") for s in STAGES}, state="done", site=name,
                     engagement=None, scope_sha256=None).save(run_dir)


def scope_bytes(d: Path) -> tuple:
    return tuple((d / f).read_bytes() if (d / f).is_file() else None
                 for f in ("scope.allow", "scope.deny", "scope.fragile"))


def holds_lines(d: Path) -> bool:
    """sitekey.holds_lines: deny or fragile holds anything beyond the bare header (an empty file holds lines)."""
    return any(not (d / f).is_file() or (d / f).read_bytes() != HEADER.encode()
               for f in ("scope.deny", "scope.fragile"))


def write_union(d: Path, files: dict) -> None:
    """sitekey.write_union: the header plus the labelled lines copied from covering sites."""
    for fname in ("scope.deny", "scope.fragile"):
        block = "".join(f"{LABEL}{', '.join(sorted(set(src)))}\n{cidr}\n"
                        for cidr, src in sorted(files.get(fname, {}).items(),
                                                key=lambda kv: ipaddress.IPv4Network(kv[0])))
        if (d / fname).read_text() != HEADER + block:
            (d / fname).write_text(HEADER + block)


def warning(item: dict, own_deny: set, own_fragile: set) -> list[str]:
    """cli._warning: the lines a covering site holds that this site lacks; never hashed."""
    deny = [c for c in item["deny"] if c not in own_deny]
    fragile = [c for c in item["fragile"] if c not in own_fragile]
    if not (deny or fragile):
        return []
    return [f"  warning:   site {item['site']} holds deny {', '.join(deny) or 'none'} and fragile "
            f"{', '.join(fragile) or 'none'}: not applied to this site, whose own scope is used"]


def read_ack(d: Path) -> dict | None:
    try:
        return json.loads((d / ACK_FILE).read_text())
    except (OSError, ValueError):
        return None


def acknowledge(d: Path, name: str, binds: dict) -> Path:
    """One entry per CIDR, as the engine's acknowledgement file binds it."""
    ack = read_ack(d) or {"site": name, "version": ACK_VERSION, "networks": []}
    entry = {k: binds[k] for k in ("cidr", "gateway_mac", "no_gateway_reason", "deny", "fragile", "intensity")}
    entry["at"] = now_iso()
    ack["networks"] = [e for e in ack["networks"] if e["cidr"] != binds["cidr"]] + [entry]
    (d / ACK_FILE).write_text(json.dumps(ack, indent=1))
    return d / ACK_FILE


def check_ack(d: Path, binds: dict) -> list[str] | None:
    """authorisation.check_ack's reasons for this network, None with no acknowledgement at all."""
    ack = read_ack(d)
    if ack is None:
        return None
    entries = [e for e in ack["networks"] if e["cidr"] == binds["cidr"]
               and e["gateway_mac"] == binds["gateway_mac"] and e["no_gateway_reason"] == binds["no_gateway_reason"]]
    if not entries:
        return [NOT_ACKNOWLEDGED]
    (entry,) = entries
    cidr = entry["cidr"]
    problems = [f"{x} was in scope.deny when {cidr} was acknowledged and is not denied now: "
                f"a widening needs a new acknowledgement; {REACK}" for x in entry["deny"] if x not in binds["deny"]]
    problems += [f"{x} was in scope.fragile when {cidr} was acknowledged and is not fragile now: "
                 f"a widening needs a new acknowledgement; {REACK}" for x in entry["fragile"]
                 if x not in binds["fragile"]]
    return problems


def canon(nets) -> list[str]:
    return [str(n) for n in sorted({ipaddress.IPv4Network(str(n)) for n in nets})]


def snapshot(d: Path, name: str, net: dict) -> tuple[dict, str]:
    """authorisation.Snapshot.hashed() of this site and network, and the preset label."""
    resolved, _ = resolve_intensity(DEFAULT_INTENSITY)
    binds = {"cidr": net["cidr"], "site": name, "gateway_mac": net["mac"] or None,
             "no_gateway_reason": None if net["mac"] else net["reason"],
             "deny": canon(load_cidrs(d / "scope.deny")), "fragile": canon(load_cidrs(d / "scope.fragile")),
             "intensity": {k: getattr(resolved, k) for k in KEYS},
             "statement_sha256": hashlib.sha256(STATEMENT.encode()).hexdigest(), "version": ACK_VERSION}
    return binds, resolved.preset


def token_of(binds: dict) -> str:
    text = json.dumps(binds, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def screen(name: str, net: dict, binds: dict, preset: str) -> list[str]:
    """authorisation.screen's lines, the token line last."""
    item = network_item(net)
    if binds["gateway_mac"]:
        gateway = f"{net['gateway']} ({binds['gateway_mac']})"
    else:
        gateway = f"{NO_GATEWAY_LINE} (why: {binds['no_gateway_reason']})"
    _, estimate_text = discover_text([net])
    return [f"site {name}: acknowledge this network once, for every scan of it without an engagement",
            f"  statement: {STATEMENT}",
            f"  site:      {binds['site']}",
            f"  network:   {binds['cidr']} on {item['iface']} (this machine {item['scanner_ip']})",
            f"  gateway:   {gateway}",
            f"  addresses: {item['address_count']}",
            f"  discover estimate: {estimate_text}",
            f"  deny:      {', '.join(binds['deny']) or 'none'}",
            f"  fragile:   {', '.join(binds['fragile']) or 'none'}",
            f"  intensity: {', '.join(f'{k} {v}' for k, v in sorted(binds['intensity'].items()))} "
            f"(the {preset} preset)",
            f"  also:      {AUTO_FRAGILE_LINE}",
            f"  form:      acknowledgement version {binds['version']}",
            f"  token: {token_of(binds)}"]


# --- covering sites (sitecover) ----------------------------------------------------------------

def _created(d: Path) -> tuple[str, str]:
    try:
        value = yaml.safe_load((d / "site.yml").read_text()).get("created")
        if isinstance(value, str):
            value = datetime.fromisoformat(value)
        if isinstance(value, datetime) and value.utcoffset() is not None:
            return value.isoformat(timespec="seconds"), "created"
    except (OSError, ValueError, AttributeError, yaml.YAMLError):
        pass
    mtime = (d / "site.yml").stat().st_mtime
    return datetime.fromtimestamp(mtime).astimezone().isoformat(timespec="seconds"), "modified"


def _last_scan(runs: Path) -> str | None:
    best, best_dt = None, None
    for run_json in (runs.glob("*/run.json") if runs.is_dir() else ()):
        try:
            started = json.loads(run_json.read_text())["started"]
            when = datetime.fromisoformat(started)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if when.utcoffset() is not None and (best_dt is None or when > best_dt):
            best, best_dt = started, when
    return best


def covering_sites(sites: Path, runs: Path, net: dict) -> list[dict]:
    network = ipaddress.IPv4Network(net["cidr"])
    keys = {site_key(net["cidr"], net["mac"], n) for n in range(MAX_N + 1)}
    items = []
    for d in sorted(p for p in sites.iterdir() if p.is_dir() and NAME_RE.fullmatch(p.name)):
        name = d.name
        if name == TEMPLATE_SITE:
            continue
        if KEY_RE.fullmatch(name) and site_state(sites, runs, name) == "orphan" \
                and (name in keys or not holds_lines(d)):
            continue      # a draft of THIS network's family, or any untouched draft: not covering (QSPN-DRAFT-2)
        if TEMPLATE_ALLOW.is_file() and (d / "scope.allow").is_file() \
                and (d / "scope.allow").read_bytes() == TEMPLATE_ALLOW.read_bytes():
            continue      # still the template's own copy: nothing of this network
        unparseable = None
        try:
            allow = load_cidrs(d / "scope.allow")
        except ValueError as exc:
            allow, unparseable = [], str(exc)
        if unparseable is None and not any(a.overlaps(network) for a in allow):
            continue
        lines = [str(a) for a in allow]
        if unparseable is not None:
            why = f"scope.allow does not parse ({unparseable}): this site cannot be used"
        elif lines != [net["cidr"]]:
            why = f"scope.allow {', '.join(lines)} is not exactly {net['cidr']}: this site cannot be used for this network"
        else:
            why = None
        ack = read_ack(d)
        entries = [e for e in (ack["networks"] if ack else ()) if e["cidr"] == net["cidr"]]
        try:
            display = yaml.safe_load((d / "site.yml").read_text())["display_name"]
        except (OSError, KeyError, TypeError, yaml.YAMLError):
            display = name
        created, kind = _created(d)
        deny, fragile = load_cidrs(d / "scope.deny"), load_cidrs(d / "scope.fragile")
        items.append({"site": name, "display_name": display, "created": created, "created_kind": kind,
                      "last_scan": _last_scan(runs / name), "allow": lines, "deny_lines": len(deny),
                      "deny": [str(n) for n in deny], "fragile": [str(n) for n in fragile],   # file order
                      "fragile_lines": len(fragile), "why": why,
                      "managed": (d / "engagements").is_dir() and any((d / "engagements").glob("*.yml")),
                      "exact": bool(net["mac"]) and name in keys
                      and any(e["gateway_mac"] == net["mac"] for e in entries),
                      "confirmed_at": max((datetime.fromisoformat(e["at"]) for e in entries), default=None)})
    return items


def select(items: list[dict]):
    """sitecover.select: managed refused first; one exact wins; else the list, newest confirmation first."""
    managed = sorted(i["site"] for i in items if i["managed"])
    if managed:
        return "refused", (managed[0], f"site {managed[0]}: {MANAGED}: a free scan never runs on it")
    exact = [i for i in items if i["exact"]]
    if len(exact) == 1:
        (w,) = exact
        if w["why"] is not None:
            return "refused", (w["site"], f"site {w['site']}: {w['why']}")
        return "exact", (w, order(i for i in items if i is not w))
    if not items:
        return "none", None
    return "list", order(items)


def order(items) -> list[dict]:
    items = list(items)
    dated = sorted((i for i in items if i["confirmed_at"]), key=lambda i: (-i["confirmed_at"].timestamp(), i["site"]))
    return dated + sorted((i for i in items if not i["confirmed_at"]), key=lambda i: i["site"])


def main(argv) -> int:
    watch_parent()              # NEXT 384(a): exit 97 once orphaned (tests/fake_engine.py)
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
        sys.stdout.write('{\n "status": "ask",\n "rc": 2,\n "scr')
        return 2
    if mode == "crash":
        raise RuntimeError("fake quickstart: crash (FAKE_QS=crash)")
    call = Call(args, Path(os.environ["SCAN_SITES_DIR"]), Path(os.environ["SCAN_RUNS_DIR"]))
    try:
        rc = call.run()
    except (ValueError, OSError) as exc:          # main()'s one-line refusals still give the object
        rc = call.refuse(f"scan: {exc}")
    out = call.out
    out.update(rc=rc, refusals=call.refusals)
    print(json.dumps(out, indent=1), flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
