"""scan: command line for the engine.

  scan run --site S --engagement ID --profile quick|standard|full
           (--range CIDR | --target NAME | both)
           [--stages a,b] [--no-baseline] [--no-analyst] [--full-web] [--allow-gaps]
           [--run-id ID] [--despite-unconfirmed-stop]
                                      a `--range` is a network address: `--range 192.0.2.5/28` is
                                      refused, never read as 192.0.2.0/28 (ONE-LIST #12)
                                      `--stages` must be a subset of --profile's stages
                                      (config/profiles.yml): a run may narrow its profile, never
                                      add a stage the approved profile does not run (SAFE1)
                                      `--target` names a host to scan (repeatable; one flag may
                                      list several, comma-separated). Each is resolved once, here,
                                      before any run folder, and what it resolves to is in scope for
                                      that run, for that name (scanengine.resolve).
                                      after the scan, `analyse`, then `analyst` (only for a site
                                      with an analyst block; --no-analyst skips it) and `report`.
                                      A repeat run skips nuclei on web services unchanged since
                                      the previous same-profile run (at most 7 days) and carries
                                      their findings, marked; --full-web scans every service.
                                      `scan doctor`'s questions are asked of this host and of this
                                      site first: what stops a selected stage is a refusal, what
                                      stops nothing is recorded in run.json's `pre_run_gaps`, and
                                      --allow-gaps starts the run past a refusal, marking it there.
                                      A run whose stop the console could not confirm refuses every
                                      run until it is cleared; --despite-unconfirmed-stop (never
                                      --allow-gaps) starts anyway, marking it there (NEXT 190 b).
                                      A site with no `env.json`, or one older than the doctor would
                                      trust, gets it re-read from this host first (the step
                                      `scan doctor --detect` takes).
  scan run --site S --profile quick|standard|full [--range CIDR] [...]
                                      no --engagement: a free run (D-24a), authorised by the site's
                                      acknowledgement (scan site authorise) of the one network
                                      this machine is on now; it scans scope.allow's one CIDR (or
                                      a --range inside it), names refused, for at most 8 h
  scan quickstart [--site NAME | --site-per-network [--use-site NAME | --new-site]]
                  [--profile standard] [--remove CIDR]… [--i-am-authorised TOKEN] [--run-id ID] [--json]
                                      one command from a fresh machine to a report (Z0.4): the site
                                      (default `local`) made if missing, this machine's network
                                      proposed and written as its scope.allow, the one-time
                                      acknowledgement screen and token when the network is not
                                      acknowledged yet (exit 2 until the token is given back), then
                                      a free run and the report's path. Never asks per scan, except under
                                      --site-per-network: every call there asks (a screen and token; a cover ask has a token per listed site, none of its own),
                                      detects the network first, files the scan under that network's own
                                      site (net-<hash of CIDR + gateway MAC>), lists any other site that
                                      already covers it (--use-site NAME --i-am-authorised <that site's token> uses one as it stands; --new-site
                                      makes another) and copies their deny/fragile lines into a new site.
                                      --run-id: the run's id, as `scan run --run-id` (the console
                                      picks it to watch the folder); --json: stdout carries one
                                      JSON object at exit and nothing else (the console's P3
                                      contract: docs/superpowers/specs/2026-11-24-quickstart-json.md)
  scan site new NAME [--display-name D] [--timezone T] [--nuclei-templates PATH]
                   [--siem none|wazuh] [--siem-host H] [--credential-file F]
                   [--report-org O] [--report-footer F]
                                      a site folder that loads, made from the one site this repo
                                      commits: the three scope files copied, a generated site.yml,
                                      a rules.yml stub and an empty engagements/, then the next
                                      commands in the order that works (spec §8d step 1). Defaults:
                                      the name, this host's timezone (UTC when unreadable),
                                      ~/nuclei-templates, --siem none
  scan site authorise --site S [--i-am-authorised TOKEN]
                                      the one-time acknowledgement of a free/internal site (D-24a):
                                      this machine's network as scope.allow names it, its gateway
                                      (or why none), address count, discover estimate, every deny,
                                      fragile and intensity value it binds, and a token over all of
                                      them (not a secret); only that token, with nothing changed
                                      since, writes sites/<site>/authorisation.yml and its audit line.
                                      Refused on sites/example and on a site with any engagement
  scan scope propose --site S [--remove CIDR]… [--write] [--replace] [--json]
                                      the network this machine is on (its own interfaces and
                                      gateway), what was left out and why, the discover estimate
                                      (no token: scan site authorise shows it, where it is checked);
                                      --write makes it
                                      scope.allow (refused over a hand-edited one unless --replace;
                                      refused on sites/example and on a managed site, one with any
                                      engagement); one network per scan for now
  scan engagement new --site S --id ID --approver-name N --approver-role R --approver-email E
                      --profiles quick,standard --from ISO --to ISO
                      [--ranges A,B] [--hosts H1,H2] [--approved-on YYYY-MM-DD]
                      [--sector S] [--frameworks F1,F2]
                      [--network-limit [--limit-rps N] [--limit-pps N]]
                      an approval covers ranges, hostnames, or both: at least one of the two;
                      it runs at standard speed (scale) unless the client's network has a
                      traffic limit or sensitive equipment (--network-limit: today, capped by
                      the client's numbers if its IT team gave any)
  scan engagement check --site S --id ID --profile P (--range CIDR | --host NAME)
  scan doctor --site S [--detect] [--probe] [--json] [--confirm KIND [--operator NAME]]
             [--profile quick|standard|full]
                                      what this host cannot do and what this site's folder lacks,
                                      said before a run costs it twenty minutes (spec §8d step 2):
                                      one line per check, every failure naming the one command that
                                      fixes it, exit 1 when a check stops a run. --detect reads this
                                      host into sites/<site>/env.json first (step 2a); --probe also
                                      asks this site's SIEM and model endpoint, the two checks that
                                      leave this host; --confirm KIND records the name vouching for
                                      one descriptor kind, $USER when --operator is absent.
  scan rebuild RUN_DIR [--site S]     re-derive versions.json from versions.xml, re-run
                                      inventory/rules/diff on existing raw files and write the run's
                                      rule-stats.json, in the site run.json records (--site only for
                                      an M1 run, or the same)
  scan report RUN_DIR [--site S]      write report.html/.pdf + annex.html/.pdf into the run folder
  scan validate RUN_DIR --truth FILE score the run's inventory.json against a ground-truth file (ACC1):
                                      per-layer misses and false positives, written as accuracy.json
                                      in the run folder; exit 0 clean, 1 not clean, 2 refused
  scan validate --site S --all --truth FILE
                                      score every run of the site that has an inventory.json, oldest
                                      first: runs/<site>/accuracy-index.json (per-run, per-layer miss
                                      and false-positive rates) and a short trend; exit by the latest
                                      scored run (0 clean, 1 not), 2 refused or nothing to score
  scan export-cves RUN_DIR [--out FILE]
                                      every CVE the lookup decided, with its verdict, as CSV: one
                                      row each — the `ruled_out` ones and the ones the report's
                                      tables hide included — on stdout, or into the file --out
                                      names; the run page offers the console's own download of
                                      the same rows
  scan analyst RUN_DIR [--site S]     AI notes (advisory) beside the run: analyst.md/json
  scan import-harness DIR --site S --range CIDR --scanner-ip IP --started ISO [--oui CSV]
  scan eval [CASE]… [--root DIR] [--freeze]
                                      the corpus under eval/corpus/, offline and in this process: no
                                      target, no site, no tool (spec §8d product loop `:483-487`)
  scan tools                          which tools are installed / privileged
  scan stats [--site S]… [--since YYYY-MM-DD] [--json]
                                      what each rule did across a site's runs, as counts and nothing
                                      else: fired, what the site accepted, called a false positive or
                                      let lapse, how often it was wrong, and the unknown-role trend
                                      (spec §8d product loop `:483-485`: exported as counts only,
                                      never hostnames). A run whose rule-stats.json is missing or
                                      unreadable is named, never summed as zeroes; a site with no
                                      statistics of any kind is an absence and exits 0
  scan update-oui                     download the IEEE OUI registry
  scan import-oui FILE                install an IEEE oui.csv fetched by hand (offline hosts, or when
                                      the download is refused); a file with too few MA-L rows is refused
  scan purge --site S [--apply] [--older-than 90d] [--class raw|derived|record] [--run ID]
             [--trash | --no-trash] [--operator NAME]
                                      what this site's retention policy would take: one line per
                                      file, the rule that selected it, then the totals; a dry run
                                      unless --apply, which deletes exactly the plan the last dry
                                      run printed and spends it

A run needs a site, a written engagement and a host that can run the stages it was asked for
(spec §8b, §8d step 2): every refusal below is a line on stderr and exit 2, before any run folder
exists — a doctor gap prints the check's own reason and the one command that fixes it, and what the
run started past is in run.json as `pre_run_gaps`. Runs live in runs/<site>/<run id>/, audit in
runs/<site>/audit.jsonl — or under SCAN_RUNS_DIR, which is how the console points the engine at
the same tree it reads (see runs_dir()). --run-id lets the console pick the id (spec §7 "M2
decisions") so it can watch that folder from the moment it starts the child; every run folder also
carries engine.pid, the pid a caller uses to stop an engine that will not die on its own. Nothing
here ever deletes any of it, at any age: only `scan purge` does, and only when a person runs it.

Every command that writes into a run folder — `run`, `rebuild`, `report`, `analyst`,
`import-harness` — first takes that site's shared lock (scanengine/sitelock.py), so a `scan purge`
moving its bytes away is refused like any other refusal, before a file is written; two of these
commands still overlap each other, since a shared lock excludes only a purge.

Exit codes: 0 finished or nothing blocking, 1 a stage failed, the run stopped or a blocking gap,
2 refused.
`scan purge` answers the same three: 0 the plan was printed, or applied with every planned file gone,
1 a file could not be moved or unlinked, 2 an unknown site, a busy site, a bad filter, no plan file
to apply, or a stored plan that no longer matches this tree under this policy (both hashes named,
nothing deleted, the plan kept for the next dry run).
"""
import argparse
import contextlib
import csv
import io
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path

from scanengine import (accuracy, analyst, authorisation, authority, baseline, cdn, doctor, engagement, engineversion,
                        environment, estimate, evalcorpus,
                        hostscope, inventory, onboarding, oui, purge, purge_delete, report,
                        prestart, report_plan, report_vulns, resolve, rulestats, scopeprop, siem, tools, vulns)
from scanengine import exceptions as site_exceptions
from scanengine.analyse import NO_VENDOR_TABLE, analyse
from scanengine.authority import effective_time_budget
from scanengine.grammar import Ctx
from scanengine.guard import MODES as FRAGILE_MODES, TIERPLAN, Guard, HvSources, TierSources, scrub_nuclei_jsonl
from scanengine.text import plural
from scanengine import hostnet, samehost, sitecover, sitekey
from scanengine.intensity import (DEFAULT_INTENSITY, approval_intensity, resolve_intensity, speed_summary,
                                  tls_parallel_source)
from scanengine.inventory import agent_active, agent_not_reporting, agent_status_unknown
from scanengine.pipeline import POST_STAGES, STAGE_ORDER, run_pipeline
from scanengine.run import (COUNTS_NOT_SHOWN, PROBLEM_STATES, RUN_ID_RE, RunState, run_id_ok, StageState, attached_links, local_ips, new_run_dir, now_iso,
                            private_mkdir, scanner_route_for)
from scanengine.scope import NameMap, host_bits_refusal, load_cidrs
from scanengine.scope import link_edges as scope_link_edges
from scanengine.site import (NAME_RE, FragileSettings, Retention, Site, SiteError, load_site, scope_sha256,
                             sites_dir)
from scanengine.sitelock import PRINT_ORPHAN_HINT, LockHeld, acquire, acquire_print
from scanengine.stages import StageContext, discover, ports, versions

# a name target's resolver, and the resolution itself: module attributes so a test can swap in an
# answer for a name without touching DNS (no test in this repo asks the DNS anything)
resolver = resolve.a_records
resolve_targets = resolve.resolve_targets

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config"           # product defaults: rules.yml, profiles.yml, cdn.yml
RUNS = ROOT / "runs"               # the default runs root: an unset SCAN_RUNS_DIR keeps it
HARNESS_FILES = ("discover.xml", "ports.xml", "versions.xml", "nuclei.jsonl", "wazuh_agents.txt")
# `scan purge` (M7b Task 11): the three classes a site's policy can age out, the one age unit
# `--older-than` speaks, and the floor under which a dry run warns rather than refuses. The floor is a
# warning and not a refusal because compliance scope is still an open product question
# (scanengine/site.py:155-159) — a site that keeps less than six months of raw is a decision, not a
# mistake, and it is the operator's to make with the number in front of them.
PURGE_CLASSES = ("raw", "derived", "record")
OLDER_THAN_RE = re.compile(r"^(?P<days>\d+)d$")
COMPLIANCE_FLOOR_DAYS = 180
UNCLASSIFIED_HEADING = "unclassified (kept: this plan knows no class for it)"


def runs_dir() -> Path:
    """Where run folders and per-site audit logs live, read at call time: SCAN_RUNS_DIR when the
    caller set it — app/manager.py sets it for the engine it launches, so the engine writes into
    the very tree the console reads — and this repo's runs/ otherwise."""
    override = os.environ.get("SCAN_RUNS_DIR")
    return Path(override) if override else RUNS


def summary(run_dir: Path) -> str:
    inv, fin = run_dir / "inventory.json", run_dir / "findings.json"
    if not inv.exists() or not fin.exists():
        return f"run {run_dir.name}: analysis produced no inventory (see run.json)"
    devices = json.loads(inv.read_text())
    findings = json.loads(fin.read_text())
    agented = [d for d in devices if agent_active(d)]       # monitored: an active agent only
    silent = sum(1 for d in devices if agent_not_reporting(d))
    odd = sum(1 for d in devices if agent_status_unknown(d))      # NEXT 432 N6: counted apart
    coverage = (" · SIEM agents not checked" if any(not d.get("wazuh_checked", True) for d in devices)
                else f" · with active SIEM agent {len(agented)} devices"
                     f" / {sum(len(d['ips']) for d in agented)} addresses"
                     + (f" · agent installed, not reporting {silent}" if silent else "")
                     + (f" · agent status unknown {odd}" if odd else ""))
    lines = [f"run {run_dir.name}: addresses {sum(len(d['ips']) for d in devices)} · devices {len(devices)}"
             + coverage]
    for f in findings["findings"]:
        if not f["devices"] and isinstance(f.get("agents"), list):   # a device-less fleet finding
            lines.append(f"  [{f['severity']:<6}] {f['title']}: {len(f['agents'])} agent(s)")
            continue
        lines.append(f"  [{f['severity']:<6}] {f['title']}: "
                     + ", ".join(d["id"] + (f" ({d['name']})" if d["name"] else "") for d in f["devices"]))
    lines += [f"  rule error: {e}" for e in findings["rule_errors"]]
    return "\n".join(lines)


def _has_versions_xml(run_dir: Path) -> bool:
    """True when the run kept raw versions XML: the single versions.xml, or per-host versions/*.xml
    (a scale run). A bare versions/ folder does not count: purge removes the XML and may leave the
    folder, and deriving from nothing would overwrite versions.json with {}."""
    return (run_dir / "versions.xml").exists() or any((run_dir / "versions").glob("*.xml"))


def exit_code(state: RunState) -> int:
    """A stopped run, or one with any failed stage, is a failure for the caller."""
    if state.state == "stopped" or any(s.state in PROBLEM_STATES for s in state.stages.values()):
        return 1
    return 0


# `scan quickstart --json` collects every refusal line printed while it runs (its own and those of
# the commands it chains), so the console reads why from the object, not from stderr; None = off
_REFUSALS: list[str] | None = None


def _refused(line: str) -> int:
    print(line, file=sys.stderr)
    if _REFUSALS is not None:
        _REFUSALS.append(line)
    return 2


def _site_lock(site_runs: Path):
    """The site lock every command that writes run data holds (M7b, D6): shared, so two readers of
    one site still overlap each other as they always did and only a purge, which locks the site
    exclusive, excludes them — the one overlap that can lose a file. Never waits, so a busy site is
    a refusal and not a stall. Returns the lock, or an error message for the caller to refuse, the
    shape `_run_site` answers with. The caller releases it in a `finally`; the fd also goes with a
    killed engine, so a run cannot strand its site behind a lock nobody holds."""
    try:
        return acquire(site_runs, shared=True, block=False), None
    except LockHeld as held:
        return None, str(held)


def _site_clock(state_time: str, site: Site) -> str:
    """A run timestamp as the site's own clock reads it, so a baseline line and its tz label
    agree with the client's wall clock rather than with the scanner's."""
    return datetime.fromisoformat(state_time).astimezone(site.tz()).isoformat()


def _redetect_env(site: Site, now: datetime, infos: dict) -> None:
    """This site's `env.json`, re-read from this host when the folder has none or one older than the
    doctor would trust (`doctor.ENV_MAX_AGE_HOURS`): the console has no `scan doctor --detect` to
    press, so a run is what keeps a site's descriptor from rotting, and a run is never doomed to carry
    "no environment descriptor" (spec §8d 2a, decision E2). The doctor's own two calls, through the
    same seams, and nothing else here writes a descriptor.

    `infos` is the inventory the gate is about to be checked against, passed in rather than probed
    here: the two readers describe one host, and a probing inventory is every found tool's version
    argv, each capped at ten seconds, so a second probe would cost a minute before a run folder
    existed (`scanengine/environment.py`: `detect` probes for itself only when given nothing).

    Every failure is swallowed, which is the whole design: a host that will not say what it is costs
    the run the gate's own annotation about its descriptor, never a refusal, so a step a run takes on
    the operator's behalf can never refuse the run it was meant to let happen. Reading the file the
    run is about to replace is part of that step, not a precondition of it: a truncated `env.json` — a
    killed write, an editor's stub — is read inside the swallow, so it lands as a descriptor to
    replace rather than as a traceback or a refusal two lines before the gate."""
    try:
        d = environment.load(site.dir)
    except (OSError, ValueError, TypeError):  # `load` is total today; this is the same promise again
        d = None                              # a file that will not read is a descriptor to replace
    if d is not None:
        try:
            if environment.age_hours(d, now) <= doctor.ENV_MAX_AGE_HOURS:
                return                        # a descriptor this fresh describes this host
        except (TypeError, ValueError):
            pass                              # a stamp that is not a date is a descriptor to replace
    try:
        environment.write(site.dir, environment.detect(site, _host_probes(), now=now,
                                                       tools_infos=infos))
    except Exception:                         # noqa: BLE001 - an annotation, not a gate; see above
        pass


def install_stop_handler(guard) -> None:
    """SIGINT (Ctrl-C, and the console's Stop), SIGTERM and SIGHUP all stop the run: an engine killed
    any of those ways would otherwise leave its tools scanning in their own process groups, sending
    packets with nothing left to stop them (audit 1, 14 Nov). The handler only starts a thread:
    a signal handler runs in the main thread, which is usually blocked in the tool's Popen.wait()
    holding that Popen's wait lock, so a stop that waits on the same Popen inside the handler
    deadlocks (found 13 Nov by the M2 Stop test). Not a daemon thread: the escalation to SIGKILL
    must finish even if the main thread is already on its way out."""
    def stop_now(*_):
        threading.Thread(target=guard.stop, name="stop").start()

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop_now)


FREE_NO_NAMES = "free mode scans the detected network only; names need an engagement"
FREE_NOT_JUDGED = "free run refused: its acknowledgement could not be judged"


# NEXT 190 (b): the loopback console writes this file into a run folder when it could not confirm that run's Stop
# (app/manager.py STOP_MARKER; only the console writes or removes it). While one holds, the console starts nothing on any site,
# and a scan started here by hand refuses the same way unless --despite-unconfirmed-stop says otherwise.
STOP_MARKER = "stop-not-confirmed"


def unconfirmed_stops(root: Path) -> list[str]:
    """`<site>/<run>` for every run folder under `root` holding a stop-not-confirmed marker: a plain file (lstat, never
    opened; a link or a folder of that name is no marker), read as feedview.stop_unconfirmed reads it. Folders are walked as
    the console's own `_run_dirs` walks them: a site name passing NAME_RE and a run id passing RUN_ID_RE, real folders only
    (a symlinked site or run folder is never followed), an unlistable folder skipped. Never removes a marker: whether its
    engine and tools are gone is the console's judgement, not this command's."""
    import stat as _stat

    def real_dir(path: Path) -> bool:
        try:
            return _stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            return False

    def listed(path: Path) -> list[Path]:
        try:
            return sorted(path.iterdir())
        except OSError:
            return []
    out = []
    for base in listed(root):
        if not (NAME_RE.fullmatch(base.name) and real_dir(base)):
            continue
        for run in listed(base):
            if not (RUN_ID_RE.fullmatch(run.name) and real_dir(run)):
                continue
            try:
                if _stat.S_ISREG(os.lstat(run / STOP_MARKER).st_mode):
                    out.append(f"{base.name}/{run.name}")
            except OSError:
                pass
    return out


NO_PRINT_AT_START = f"{report.NO_CHROME}: this run's report stage will fail to print the PDF report"


def cmd_run(args) -> int:
    site = load_site(args.site)                     # a bad site is a message and exit 2
    # NEXT 190 (b): a stop the console could not confirm may have left a scan's tools running, on this site or another;
    # refused first (review S2: before any name is looked up, any tool probed, env.json re-read or the run folder made), as
    # the console refuses its own starts. Its own override only: --allow-gaps (the console's ticked box) waves through
    # doctor gaps, never this. The fix line names the file read, so a console on another runs root shows (review S1).
    root = runs_dir()
    marked = unconfirmed_stops(root)
    if marked and not args.despite_unconfirmed_stop:
        for where in marked:
            _refused(f"scan: run {where}: its stop was not confirmed, so its tools may still be running\n"
                     f"scan: fix: stop them by hand (runbook); the console clears the mark when it can check they are "
                     f"gone, else remove {root / where / STOP_MARKER} by hand once they are; "
                     f"or pass --despite-unconfirmed-stop")
        return 2
    # a bad profile file is one refusal line and exit 2 (ProfileError is a ValueError, so main's
    # own handler prints it): never a traceback from the ports stage half way through a scan
    profiles = engagement.load_profiles(CONFIG / "profiles.yml")
    profile = profiles[args.profile]
    selected = args.stages.split(",") if args.stages else profile["stages"]
    unknown = sorted(set(selected) - set(STAGE_ORDER))
    if unknown:
        return _refused(f"unknown stage {unknown[0]!r}; choose from {', '.join(STAGE_ORDER)}")
    # SAFE1: the approval names a profile, so the profile's own stages are all it approves. A run
    # may narrow them (`--stages ports,web` under standard), never add one: a quick approval is not
    # an approval for `versions`. One line per stage, before the gate and the run folder; the same
    # function refuses the console's form, so both say it in the same words.
    outside = engagement.stage_problems(profiles, args.profile, selected)
    for problem in outside:
        _refused(problem)
    if outside:
        return 2
    if args.run_id is not None and not run_id_ok(args.run_id):
        return _refused(f"run id {args.run_id!r} is not a run id: 20261112_145000, "
                        f"or 20261112_145000-2 for a second run in the same second")
    names, problems = hostscope.split_hosts(",".join(args.target_names or []))
    if problems:
        return _refused("--target: " + "; ".join(problems))
    # no --engagement is a free run (D-24a): its authority is the site's acknowledgement of the one
    # network this machine is on now, judged below, and it scans that network only, never a name
    free = args.engagement is None
    if free and names:
        return _refused(FREE_NO_NAMES)
    if not free and args.range is None and not names:
        return _refused("a run needs a target: pass --range CIDR, --target NAME, or both")
    if args.range is not None:
        # a range is a network: `192.0.2.5/28` is 192.0.2.0/28 to a loose reader, a block of 16
        # addresses the operator did not name. Refused here, in the scope loader's own words, before
        # the gate, the run folder and the first packet (ONE-LIST #12)
        refusal = host_bits_refusal(args.range, "--range")
        if refusal:
            return _refused(refusal)
    # the run's one Scope: a free run's acknowledgement is judged against this object, its ranges
    # are taken from it, and the guard is handed it (narrowed below), so nothing between the check
    # and the run can widen what is scanned [R:S2]
    scope = site.scope()
    mine = local_ips()
    links = attached_links()        # NEXT 434: no link's broadcast or network address is ever a target
    target_range = args.range
    if free:
        # the acknowledgement gate (D-24a): the site holds one, the allow file's one network is
        # attached to this machine now [R:M8], and `check_ack` finds nothing widened since (gateway,
        # deny, fragile, intensity, statement, host). Every problem is printed; nothing below runs
        # until there are none.
        now = datetime.now().astimezone()
        auth, problems = authority.free_authority(site, scope, now)
        for problem in problems:
            _refused(problem)
        if problems:
            return 2
        if auth is None:                            # no authority and no reason: still a refusal
            return _refused(FREE_NOT_JUDGED)
        (judged,) = auth.ranges
        if target_range is None:
            target_range = judged                   # the run's one range is the judged CIDR [R:M1]
        else:
            try:
                inside = ipaddress.IPv4Network(target_range).subnet_of(ipaddress.IPv4Network(judged))
            except ValueError as exc:
                return _refused(f"--range: {exc}")
            if not inside:
                return _refused(f"--range {target_range} is not inside the acknowledged {judged}")
    targets = []
    if target_range is not None:
        try:
            targets = scope.hosts(target_range, exclude=mine, links=links)
        except ValueError as exc:
            return _refused(str(exc))
        if not targets:
            return _refused("no in-scope addresses in that range"
                            + scope.edges_said(target_range, exclude=mine, links=links))
    if free:
        # a record, not a gate here: the acknowledgement binds deny and fragile itself
        try:
            scope_hash = scope_sha256(site.dir)
        except SiteError:
            scope_hash = None
    else:
        # the engagement gate (spec §8b): the approval, the window, the range, the profile and the
        # scope hash. Every problem is printed; nothing below runs until there are none.
        eng = engagement.load_engagement(site, args.engagement)
        approval_hash = engagement.engagement_checksum(eng)   # which approval, not just which id
        now = datetime.now().astimezone()
        # the scope files are hashed once, here: the gate, run.json and every audit line then carry this
        # one value, so an edit between the gate and the run folder cannot record a hash that was never
        # compared to the approval (audit 2). None = a scope file cannot be read at all, and check()
        # reads them itself so the refusal can name the missing file.
        try:
            scope_hash = scope_sha256(site.dir)
        except SiteError:
            scope_hash = None
        problems = engagement.check(eng, site, args.range, args.profile, now=now,
                                    current_sha256=scope_hash)
        for name in names:
            # a name is gated the way a range is: this approval must carry it, and the site's own
            # scope.hosts must still allow it as that file reads now. The other problems repeat per
            # name, so they are collected once.
            problems += [p for p in engagement.check(eng, site, args.range, args.profile, now=now,
                                                     current_sha256=scope_hash, host=name)
                         if p not in problems]
        for problem in problems:
            _refused(problem)
        if problems:
            return 2
        auth = authority.from_engagement(eng, approval_hash)
    # the authority narrows the scope from here on: the guard and the stages see its ranges only
    # (an engagement's approved ranges, or a free run's one judged network), so a host inside
    # scope.allow but never approved can no longer be scanned. An approval of names and no range
    # leaves NO site address in scope.
    scope = scope.narrowed(auth.ranges)
    # the one time this run asks what its names resolve to, before the run folder exists: what came
    # back is the run's, and run.json records it, so nothing later has to resolve anything again.
    named = None
    if names:
        named = resolve_targets(names, scope, resolve=resolver, patterns=site.host_patterns(),
                                exclude=mine, edges=scope_link_edges(links))
        for refusal in named.refused_names:
            _refused(f"scan: target {refusal['name']} refused: {refusal['reason']}")
        if not named.ok:
            return 2
        scope = scope.with_names(named.name_map())
    label = resolve.run_target_label(target_range, names)
    window = baseline.path(site.baseline_file)
    if site.baseline_file is not None and not args.no_baseline and \
            (not window.parent.is_dir() or not os.access(window.parent, os.W_OK)):
        # a scan without its baseline window looks like an incident, so refuse before starting
        return _refused(f"baseline file {window} is not writable; fix it or pass --no-baseline")
    infos = tools.inventory(probe=True)
    # the descriptor first, so the gaps recorded below describe the host this run has just read
    # rather than one the last `--detect` saw (`scan doctor --detect`'s own step, decision E2), and
    # from this one probe: the inventory is passed in, so the two readers of this host cost one pass
    # over the tools' version argv, not two.
    _redetect_env(site, now, infos)
    # the doctor's gate (decision E1): this host and this site's folder asked the questions
    # `scan doctor` asks, from the inventory this run just probed, before the run folder, its pid file
    # and the audit log exist. What a selected stage has no way around is a refusal — the check's own
    # reason and its one fix, the shape of every other refusal here — and what stops nothing goes into
    # run.json as `pre_run_gaps`, off this one call, so even a run that stopped at stage one says what
    # this host could not do. `doctor.for_run` drops the approvals this run is not using. This site's
    # `exceptions.yml` problems ride along, read the way the findings page reads them: an unreadable
    # item annotates the run, as the committed template promises, and stops nothing.
    checks = doctor.for_run(doctor.check_site(site, now=now, selected=selected,
                                              tools_infos=infos, kb_meta=_kb_rows(),
                                              exceptions=site_exceptions.problem_lines(site.dir)),
                            None if free else auth.id, free_run=free)
    stopped = doctor.blocking(checks)
    if stopped and not args.allow_gaps:
        for check in stopped:
            _refused(f"scan: {check.detail}\nscan: fix: {check.fix}")
        return 2
    for line in site.notices:                       # never a doctor check: that would reach the report
        print(f"scan: note: {line}", file=sys.stderr)
    # from here the run starts, so every gap it stores is one it started despite or one that stops
    # nothing: one list off these checks, `gap_lines`'s own marked shape, so a blocking detail is
    # recorded once, as `started despite: <its reason>`, and never also plain beside itself
    gaps = doctor.gap_lines(checks, overridden=True)
    gaps += [f"started despite: a stop not confirmed on {where}" for where in marked]   # NEXT 190 (b)
    # one gap among these is worth saying out loud before the first packet rather than after the
    # last: a site whose `scope.deny` holds nothing excludes nothing, and this run will wake whatever
    # is in the range it was pointed at (ONE-LIST #13). Off the doctor's own check, whose sentence
    # `gaps` carries as well, so this line, the run's page and `scan doctor` say one set of words;
    # printed below, once the run folder exists and the run is really starting.
    deny_gap = doctor.empty_deny_line(checks)
    site_runs = runs_dir() / site.name              # one client's runs never sit beside another's
    # the site's shared lock, taken before the run folder exists: a purge moving this site's bytes
    # away is refused like the gate above refuses an unapproved run, so a refusal leaves no
    # half-written run folder behind. Held for the whole run, released below in a `finally`.
    lock, error = _site_lock(site_runs)
    if error:
        return _refused(error)
    try:
        if args.run_id is None:
            run_dir = new_run_dir(site_runs, now)
        else:   # the console picked the id, so it knows the folder to watch before run.json appears
            run_dir = site_runs / args.run_id
            if run_dir.exists():
                return _refused(f"run {args.run_id} already exists under {site_runs}")
            private_mkdir(run_dir)                      # a racing same-id start raises and exits 2
        args.run_dir = run_dir                      # where `scan quickstart` finds the report
        (run_dir / "engine.pid").write_text(f"{os.getpid()}\n")   # how a caller stops this engine
        profile_sha = engagement.profile_digest(profile)     # D-23: the profile as run, on every audit line
        # what authorised the run, on every audit line: the engagement and its checksum, or a free
        # run's acknowledgement in their place (D-24a)
        by = ({"authorisation": auth.id, "authorisation_checksum": auth.checksum} if free
              else {"engagement": auth.id, "engagement_checksum": auth.checksum})
        audit_extra = {"site": site.name, **by, "scope_sha256": scope_hash,
                       "profile_sha256": profile_sha}
        if named is not None:
            # which name answered to which address, on every audit line; not `targets`, the key the
            # guard's own ALLOWED record uses for the call's targets (guard merges record over extra)
            audit_extra["name_targets"] = {t.name: list(t.addresses) for t in named.items}
        # which address to ask the routing table about, so run.json says which interface this run leaves
        # by: the range's first in-scope address, or a name run's first resolved one (no range to ask)
        probe = targets[0] if targets else named.addresses()[0]
        scanner_src, scanner_dev = scanner_route_for(probe)    # one `ip route get`: source address + interface
        state = RunState(id=run_dir.name, range=label, profile=args.profile, started=now_iso(),
                         scanner_ip=scanner_src,
                         # GIVEUP-1: the link to the FIRST target only, wired / wireless / not known
                         scan_link=_scan_link(scanner_dev),
                         privileged=infos["nmap"].privileged,
                         stages={s: StageState() for s in STAGE_ORDER if s in selected}
                         | {s: StageState() for s in ("vulns", "analyse", *POST_STAGES)},
                         site=site.name, engagement=None if free else auth.id,
                         scope_sha256=scope_hash,
                         engagement_checksum=None if free else auth.checksum,
                         ranges=list(auth.ranges),
                         authorisation=auth.record if free else None,
                         # NEXT 236: the limit this free run started under, for display; enforcement stays auth.not_after
                         free_run_hours=int(authority.FREE_RUN_MAX.total_seconds() // 3600) if free else None,
                         full_web=args.full_web,
                         pre_run_gaps=gaps,
                         # what built this run, for the report: found tools only, version included;
                         # a found binary that failed its identity check says so (its stage skips)
                         tools={i.name: {"path": i.path, "version": i.version,
                                         "privileged": i.privileged}
                                        | ({"rejected": i.rejected} if i.rejected else {})
                                for i in infos.values() if i.path},
                         targets=named.as_json() if named is not None else None,
                         # ... and the names it got nothing for, printed above and recorded here: a run
                         # that went ahead on one good name still says the other one got nothing
                         targets_refused=([dict(r) for r in named.refused_names]
                                          if named is not None else None),
                         # the ports this site asked for beyond its profile's, looked up at run start:
                         # the run page shows them even when the ports stage never ran
                         ports_extra=list(site.ports_extra()) or None,
                         engine_commit=engineversion.engine_commit(),   # which engine built it (ACC1)
                         # D-23: what the profile meant when this run started (profiles.yml is not hashed)
                         profile_definition=json.loads(json.dumps(profile, default=str)),
                         profile_sha256=profile_sha)
        state.save(run_dir)
        # no default-tls_parallel note (NEXT 55 d): it printed on every run whose site sets none, and
        # run.json's tls counts already say where the value came from (`parallel_source`); a cap or
        # a ceiling clamp is still said here
        resolved, notes = resolve_intensity(site.intensity, auth.intensity)
        for note in notes:
            print(f"scan: warning: {note}", file=sys.stderr)
        # the run exists from here, so this one is said to a run that is really starting: the site
        # excludes nothing (`scanengine/doctor.py`: NO_DENY), said once, like the note above it
        if deny_gap:
            print(f"scan: warning: {deny_gap}", file=sys.stderr)
        if report.find_chrome() is None:            # NEXT 438: said as the run starts, not when its report stage fails
            print(f"scan: warning: {NO_PRINT_AT_START}", file=sys.stderr)
        # NEXT 343 T9 (spec v6 §4, MF1): the run's fragile-tier settings, the most cautious of the site's, the engagement's
        # cap and the hidden --fragile; the guard's own tier sources come from them here, at its build, never from a stage
        fragile = engagement.fragile_settings(site.fragile, None if free else eng, getattr(args, "fragile", None))
        tier_sources = tier_sources_for(fragile, profile, site)
        if fragile.error is not None:
            print(f"scan: warning: {fragile.error}", file=sys.stderr)
        # the guard sees the run's name→address map, the one `scope` already carries: a call naming a
        # host is allowed only pinned to one of the addresses this run resolved that name to
        guard = Guard(Ctx(scope, run_dir, site.nuclei_templates, scope.name_addresses),
                      site_runs / "audit.jsonl",
                      tools.paths(infos),
                      audit_extra=audit_extra,
                      intensity=resolved, not_after=auth.not_after,
                      # the one ssh destination this run may reach: the site's SIEM (GUARD-W)
                      siem_host=site.siem_host,
                      # HYPERVISOR-CHECK-30N (S2): the guard loads exactly what the hand-off classifies with: this
                      # rules.yml with the site's on top, and the vendor table _oui_table() reads for run_pipeline below;
                      # review 7d987276 M1: only on a site whose site.yml says `hypervisor_read: true` (else no read)
                      hv_sources=(HvSources(rules=CONFIG / "rules.yml", site_rules=site.rules_file(),
                                            oui=oui.DEFAULT_OUI, profile=profile,
                                            ports_extra=site.ports_extra()) if site.hypervisor_read else None),
                      # NEXT 343 T9: the guard's own tier sources (None: no tier plan); never hv_sources (I18)
                      tier_sources=tier_sources)
        # one audit line: what this run's fragile tiers were set to, and from what; none for a run where no source said
        # anything (the defaults, no tier sources: today's run and today's audit log)
        if fragile.record() != QUIET_FRAGILE.record() or tier_sources is not None:
            guard._audit({"result": "SETTINGS", "tool": TIERPLAN, "args": [], **fragile.record(),
                          "tier_sources": tier_sources is not None})
        ctx = StageContext(run_dir=run_dir, target_range=target_range or "", scope=scope, guard=guard,
                           profile=profile, local_ips=mine, links=links, read_neigh=discover.read_neigh,
                           read_addrs=discover.read_addrs,
                           started=state.started, scanner_ip=state.scanner_ip, config_dir=CONFIG,
                           siem=siem.for_site(site, guard=guard) if "wazuh" in selected else None,
                           site_rules=site.rules_file(), tools=infos,
                           site=site, analyst=not args.no_analyst, intensity=resolved,
                           tls_parallel_source=tls_parallel_source(site.intensity, auth.intensity),
                           templates_dir=site.nuclei_templates,
                           profile_name=args.profile, full_web=args.full_web,
                           scope_sha256=state.scope_sha256, run_label=label,
                           # what the names resolved to, so the sweep sweeps them, and the ports this
                           # site asked for on top of the profile's
                           targets=tuple(named.items) if named is not None else (),
                           ports_extra=site.ports_extra(),
                           # NEXT 409: the site's default-login read switch (site.yml default_login_read)
                           login_read=site.default_login_read,
                           # NEXT 277: the site's time budget, lowered (never raised) by the engagement's (RED 3);
                           # None = no budget, today's run; pipeline.BUDGET_STAGES
                           time_budget_s=effective_time_budget(site.time_budget_s, auth.time_budget_s))
        if not args.no_baseline:
            notes = [baseline.SMB_ANON_NOTE] if "smb" in selected else None
            baseline.append_start(state.id, state.scanner_ip, label, args.profile,
                                  _site_clock(state.started, site),
                                  tz_label=site.tz_label(now), site=site.name, path=site.baseline_file,
                                  notes=notes)
        install_stop_handler(guard)
        try:
            state = run_pipeline(state, ctx, _oui_table())
        finally:
            guard.sweep_nuclei_raw(running_too=True)    # NEXT 361 r1: the run's end, however it ended
        if not args.no_baseline:
            baseline.mark_end(state.id, _site_clock(state.finished, site), path=site.baseline_file)
    finally:
        lock.release()                              # a killed engine drops it with its fd
    for name, s in state.stages.items():
        print(stage_line(name, s))
    print(summary(run_dir))
    return exit_code(state)


# NEXT 343 T9: a run's fragile settings when the site, the engagement and the CLI said nothing (no audit line for it)
QUIET_FRAGILE = FragileSettings(said=(("site", FragileSettings().mode), ("engagement", None), ("cli", None)))


def tier_sources_for(fragile, profile: dict, site) -> TierSources | None:
    """NEXT 343 T9 (spec v6 §1.1 MF1, §4): the guard's own tier sources for a run's resolved fragile settings
    (engagement.fragile_settings), or None: no tier plan. None unless the settings read (no error) and the mode is
    slow-deep or light-only (allow-only: leave-alone and anything else get none). The product rules.yml alone (never the
    site's), the vendor table the run's classify reads, the run's profile and the site's extra ports (as HvSources),
    the mode, the networks and ot_light exactly True. Never hv_sources: hv_on stays the site's hypervisor_read alone."""
    if (type(fragile) is not FragileSettings or fragile.error is not None or type(fragile.mode) is not str
            or fragile.mode not in ("slow-deep", "light-only")):
        return None
    try:
        return TierSources(rules=CONFIG / "rules.yml", oui=oui.DEFAULT_OUI, profile=profile,
                           ports_extra=tuple(site.ports_extra()), mode=fragile.mode, fragile_deep=tuple(fragile.deep),
                           ot_light=fragile.ot_light is True)
    except Exception:                       # fail closed: no tier sources, and the run goes on as today's (I4)
        return None


def stage_line(name: str, s) -> str:
    """One stage as `scan run` prints it when it ends: its counts minus the ones no reader prints
    (scanengine.run.COUNTS_NOT_SHOWN: the ports fallback's address list, the estimate's basis and
    fallback reason), so a 1,000-host fallback is a count, not a screen of addresses."""
    counts = {k: v for k, v in (s.counts or {}).items() if k not in COUNTS_NOT_SHOWN}
    return f"{name:<9} {s.state:<8} {s.reason or ''} {counts or ''}"


def run_scope(site: Site, state: RunState):
    """The scope a recorded run is judged by again, and None; or None and why it cannot be built.
    The one place that rebuilds it (Z0 RZ-1 (a)): `scan rebuild` today, any future resume too.

    [SECURITY REVIEW] judged as the live run was: the site scope narrowed by the ranges the run
    recorded (cmd_run narrows by the engagement's, and an approval of names only narrows it to
    nothing); a run that recorded none at all — an import, an old run.json — gets the site scope.
    A run that resolved name targets gets those addresses back from run.json, not from the DNS:
    scope.deny is this site's as it reads NOW, so an address denied since the run stays out.
    Then the hosts the run's scanner judged fragile (run.json `auto_fragile`, Z0.2), so a rebuild
    keeps their inventory flag. A recorded set that cannot be applied whole (not a mapping, an
    entry that is not a strict IPv4 address or has no non-blank string `signature` and `why`) is an error:
    a rebuild that dropped it would report those hosts as ordinary ones (fail closed)."""
    scope = site.scope().narrowed(state.ranges) if state.ranges is not None else site.scope()
    if state.targets:
        scope = scope.with_names(NameMap.from_json(state.targets))
    recorded = state.auto_fragile
    if recorded is None:                              # never classified: an import, a 1.1 run
        return scope, None
    if not isinstance(recorded, dict):
        return None, f"run.json auto_fragile is not a mapping ({type(recorded).__name__})"
    for ip, entry in recorded.items():
        if not isinstance(entry, dict):
            return None, f"run.json auto_fragile entry {ip!r} is not a mapping"
        for key in ("signature", "why"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                return None, f"run.json auto_fragile entry {ip!r} has no non-blank string {key!r}"
    try:
        return scope.with_auto_fragile(list(recorded)), None
    except (TypeError, ValueError) as exc:            # Scope checks every address on construction
        return None, f"run.json auto_fragile: {exc}"


def cmd_rebuild(args) -> int:
    run_dir = Path(args.run_dir)
    name, error = _run_site(run_dir, RunState.load(run_dir), args.site)
    if error:
        return _refused(error)
    lock, error = _site_lock(run_dir.parent)        # the run's own site, the purge's territory
    if error:
        return _refused(error)
    try:
        site = load_site(name)
        state = RunState.load(run_dir)
        scope, error = run_scope(site, state)
        if error:                                   # before anything is re-derived or written
            return _refused(f"{run_dir}: {error}; refusing to rebuild")
        table = _oui_table()
        finished, why = _versions_finished(run_dir, state)
        if _has_versions_xml(run_dir) and (finished is None or _only_finished_files(run_dir, finished)):
            # re-derive versions.json from the raw nmap XML with the current parser, so a run recorded
            # before a versions.json key existed (cpes, version) is analysed and reported as a current
            # one would be; an unreadable versions.xml leaves the versions.json that is there
            try:
                versions.derive(run_dir)
            except Exception as exc:                          # noqa: BLE001 - half-written tool output
                print(f"scan: warning: versions.xml not re-derived ({exc}); kept versions.json",
                      file=sys.stderr)
        if finished is None:
            _vulns_step(run_dir, scope, table)              # the normal path: the call as it always was
        else:
            _vulns_step(run_dir, scope, table, only=finished, why=why)
        done = _analyse(run_dir, site, scope, table, state.range, state.profile)
        if done:
            print(summary(run_dir))
        return 0 if done else 1
    finally:
        lock.release()


def _analyse(run_dir: Path, site: Site, scope, table: dict, target_range: str,
             profile: str) -> bool:
    """The analysis, and whether it finished — the answer both `rebuild` and `import-harness` exit
    on. The run folder's own `inventory.json` is no evidence of it: a rebuild's folder predates this
    command, so the file it finds may be the one an earlier rebuild wrote (audit item 20). A failed
    analysis is its own answer, said once, not a traceback and not exit 2: analyse reads this run's
    half-written artefacts, which is a failed rebuild rather than a refusal to start one.

    This is also where a run that scanned before `rule-stats.json` existed gets one (review §2): the
    file is a derived artefact (E9), and this counts it from the site's exceptions as they stand
    today — the only answer a rebuild can give, the live run having counted them as of its own day."""
    items, _problems = site_exceptions.for_site(site.dir)   # its problems are the pages' business
    try:
        analyse(run_dir, CONFIG, scope, table, target_range, profile,
                site_rules=site.rules_file(), coverage=site.coverage,
                scope_sha256=scope_sha256(site.dir), exceptions=items, today=date.today())
    except Exception as exc:                            # noqa: BLE001 - a torn artefact of the run
        print(f"scan: analysis failed ({type(exc).__name__}: {exc})", file=sys.stderr)
        return False
    return True


def _versions_finished(run_dir: Path, state: RunState) -> tuple[frozenset | None, str]:
    """NEXT 312: the hosts a rebuild may look CVEs up for when the run's versions step was stopped, by the console's own rule
    (app/feedview.py NEXT 255: v_settled, versions_finished): the stage's `counts.finished` list, only when it is a non-empty
    list of strings and the run itself ended stopped with its Stop confirmed (no stop-not-confirmed marker, read as
    unconfirmed_stops reads it). Any other stopped versions step: the empty set (no host), with the reason in words. Not stopped
    (done, partial, skipped, absent): None, meaning the whole inventory, exactly as before."""
    entry = state.stages.get("versions")
    if entry is None or entry.state != "stopped":
        return None, ""
    try:
        marked = stat.S_ISREG(os.lstat(run_dir / STOP_MARKER).st_mode)
    except OSError:
        marked = False
    fin = (entry.counts or {}).get("finished") if isinstance(entry.counts, dict) else None
    if marked:
        return frozenset(), "its Stop is not confirmed"
    if state.state != "stopped":
        return frozenset(), f"the run ended {state.state}, not stopped"
    if not (isinstance(fin, list) and fin and all(isinstance(i, str) for i in fin)):
        return frozenset(), "the run records no host whose versions finished"
    return frozenset(fin), ""


def _only_finished_files(run_dir: Path, finished: frozenset) -> bool:
    """Whether every raw versions file left is a finished host's own (versions/<ip>.xml, ip in `finished`), so re-deriving gives
    the same finished set (today's engine deletes the rest: stages/versions.py _keep_finished). The single versions.xml (one
    call, cut mid-write on a Stop) or any other file: no. A finished host whose file is missing is simply absent from the
    re-derived versions.json, so it gets no CVE row; the console reads the same vulns.json, so both still agree."""
    if (run_dir / "versions.xml").exists():
        return False
    files = list((run_dir / "versions").glob("*.xml"))
    return bool(files) and all(p.stem in finished for p in files)


def _vulns_step(run_dir: Path, scope, oui_table: dict, only: frozenset | None = None, why: str = "") -> None:
    """rebuild / import: the pipeline's vulns step, recorded in run.json just before analyse. `only` (NEXT 312, rebuild of a
    run whose versions step was stopped): the lookup covers just the devices the console patches (feedview v_patched): an id
    or address in it, and not fragile (the site's fragile list as it reads now, as the console's); None: all of them."""
    started = now_iso()
    devices = samehost.merge(inventory.build(run_dir, oui_table, scope, cdn.load(CONFIG / "cdn.yml")))   # NEXT 401: as analyse
    if only is not None:
        devices = [d for d in devices if d.get("fragile") is not True and only & {d.get("id"), *(d.get("ips") or [])}]
        print(f"scan: versions was stopped and {why}: no CVE lookup for any device, as the console shows none" if why else
              f"scan: versions was stopped: the CVE lookup covers the {len(devices)} device(s) whose versions finished, "
              f"as the console shows them")
    res = vulns.run_vulns(run_dir, devices)
    state = RunState.load(run_dir)
    stage = StageState(state=res.state, reason=res.reason, started=started, finished=now_iso(),
                       counts=res.counts)
    later = ("analyse", *POST_STAGES)
    state.stages = ({k: v for k, v in state.stages.items() if k != "vulns" and k not in later}
                    | {"vulns": stage}
                    | {k: v for k, v in state.stages.items() if k in later})
    state.save(run_dir)
    print(stage_line("vulns", stage))


def _run_site(run_dir: Path, state: RunState, given: str | None):
    """The site a run belongs to: run.json's own; --site only names one for an M1 run, and a
    different one is refused (the raw files were read under that site's scope and rules).
    Returns the site name, or an error message."""
    if state.site and given and given != state.site:
        return None, f"run {state.id} belongs to site {state.site}; refusing --site {given}"
    name = state.site or given
    if not name:                    # an M1 run.json carries no site: the caller has to say
        return None, f"{run_dir / 'run.json'}: no site recorded (an M1 run); pass --site SITE"
    return name, None


def _oui_table(path: Path | None = None) -> dict:
    """The IEEE vendor table, with a warning on stderr when there is none (analyse records it)."""
    table = oui.load_oui(path) if path else oui.load_oui()
    if not table:
        print(f"scan: warning: {NO_VENDOR_TABLE}", file=sys.stderr)
    return table


def cmd_report(args) -> int:
    run_dir = Path(args.run_dir)
    name, error = _run_site(run_dir, RunState.load(run_dir), args.site)
    if error:
        return _refused(error)
    lock, error = _site_lock(run_dir.parent)        # the page is written into the run's own folder
    if error:
        return _refused(error)
    try:
        try:
            printing = acquire_print(run_dir)       # one print per run, whichever process asks (NEXT 104)
        except LockHeld as held:
            return _refused(f"scan report: {held} ({PRINT_ORPHAN_HINT})")
        try:
            try:
                html_path, pdf_path = report.generate(run_dir, load_site(name),
                                                      datetime.now().astimezone())
            except report.ReportError as exc:
                return _refused(str(exc))
            for path in (html_path, pdf_path, *report.annex_paths(run_dir)):    # and the annex (NEXT 168)
                print(path)
            try:                                    # NEXT 438: a failed report stage the print just made good
                if report.record_remade(run_dir, name, datetime.now().astimezone()):
                    print(f"run {run_dir.name}: report stage failed -> done (recorded in the site's audit log)")
            except OSError as exc:
                print(f"scan report: warning: the report was made, but run.json still says the report stage failed: "
                      f"{exc}", file=sys.stderr)
            return 0
        finally:
            printing.release()
    finally:
        lock.release()


def cmd_validate(args) -> int:
    """ACC1: score a run against a ground-truth file. Reads only the run's inventory.json and the truth file; writes
    accuracy.json beside them, under the site's shared lock like every other writer of run data. Exit 0 = clean,
    1 = a miss, false positive, wrong or unchecked fact, 2 = refused (a bad truth file or inventory, a held lock, I/O)."""
    if args.all or args.site:
        return _validate_all(args)
    if args.run_dir is None:
        return _refused("scan validate: give a RUN_DIR, or --site S --all")
    run_dir = Path(args.run_dir)
    inv = run_dir / "inventory.json"
    if not inv.is_file():
        return _refused(f"{run_dir}: no inventory.json (run `scan rebuild` first, or this is not a run folder)")
    truth_path = Path(args.truth)
    try:
        raw = truth_path.read_bytes()                  # read once: what is hashed is what is scored
        truth = accuracy.parse_truth(raw, truth_path)
        devices = json.loads(inv.read_text(encoding="utf-8"))
        accuracy.check_inventory(devices)
    except accuracy.TruthError as exc:
        return _refused(str(exc))
    except OSError as exc:
        return _refused(f"scan validate: {exc}")
    except ValueError as exc:
        return _refused(f"{inv}: unreadable: {exc}")
    result = accuracy.score(devices, truth)
    doc = {"run": run_dir.name, "truth": str(truth_path), "truth_sha256": hashlib.sha256(raw).hexdigest(), **result}
    lock, error = _site_lock(run_dir.parent)
    if error:
        return _refused(error)
    try:
        tmp = run_dir / "accuracy.json.tmp"
        tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        os.replace(tmp, run_dir / "accuracy.json")
    except OSError as exc:
        return _refused(f"{run_dir}: accuracy.json not written: {exc}")
    finally:
        lock.release()
    print("\n".join(accuracy.summary_lines(result)))
    return 0 if result["clean"] else 1


def _validate_all(args) -> int:
    """`scan validate --site S --all`: every run of the site scored against one truth file, into one index beside the
    site's runs (run folders are not written). Exit by the latest scored run; 2 for a wrong call or nothing to score."""
    if args.run_dir is not None:
        return _refused("scan validate: give a RUN_DIR or --site S --all, not both")
    if not (args.site and args.all):
        return _refused("scan validate: --all needs --site S, and --site needs --all (one run is `scan validate RUN_DIR`)")
    if not NAME_RE.fullmatch(args.site):
        return _refused(f"invalid site name {args.site!r}: site name must match {NAME_RE.pattern}")
    site_runs = runs_dir() / args.site
    if not site_runs.is_dir():
        return _refused(f"{site_runs}: no runs folder for site {args.site!r}")
    truth_path = Path(args.truth)
    try:
        raw = truth_path.read_bytes()                  # read once: what is hashed is what is scored
        truth = accuracy.parse_truth(raw, truth_path)
    except accuracy.TruthError as exc:
        return _refused(str(exc))
    except OSError as exc:
        return _refused(f"scan validate: {exc}")
    # the shared site lock for the whole read-and-write, as for one run: a purge can't take run files from under the index
    lock, error = _site_lock(site_runs)
    if error:
        return _refused(error)
    try:
        index = accuracy.index_runs(site_runs, truth)
        print("\n".join(accuracy.trend_lines(index)))
        if not index["runs"]:
            return _refused(f"{site_runs}: no run with a readable inventory.json to score")
        doc = {"site": args.site, "truth": str(truth_path), "truth_sha256": hashlib.sha256(raw).hexdigest(), **index}
        out = site_runs / "accuracy-index.json"
        tmp = out.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        os.replace(tmp, out)
    except OSError as exc:
        return _refused(f"{site_runs}: accuracy-index.json not written: {exc}")
    finally:
        lock.release()
    return 0 if index["runs"][-1]["clean"] else 1


def cmd_analyst(args) -> int:
    from scanengine.analyst_validate import AnalystError
    run_dir = Path(args.run_dir)
    name, error = _run_site(run_dir, RunState.load(run_dir), args.site)
    if error:
        return _refused(error)
    # the slow writer of the five: a model call sits between the read of the run and the write of
    # its notes, which is exactly the room a purge needs to take a file out from under it.
    lock, error = _site_lock(run_dir.parent)
    if error:
        return _refused(error)
    try:
        try:
            analyst.run_analyst(run_dir, load_site(name), datetime.now().astimezone())
        except (AnalystError, report.ReportError) as exc:
            return _refused(str(exc))
        print(run_dir / "analyst.md")
        return 0
    finally:
        lock.release()


# `scan export-cves`: one CSV row per CVE the lookup decided, the `ruled_out` ones included,
# because the point of the file is that nothing the lookup decided is missing from it. The
# verdict beside each row is the one `report_vulns` already works out for the report (`tier`,
# `band`), so the export invents no arithmetic of its own. `cves_csv` is the one builder behind the
# command and the console's `/cves.csv` download (`app/web_runs.py`), so the two cannot give one run
# two answers.
CVES_CSV_COLUMNS = ("ip", "hostname", "port", "product", "cve", "cvss", "severity", "kev",
                    "epss", "tier", "status", "release", "fixed_version")
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")   # a value a spreadsheet would run (OWASP)


def _is_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _cves_num(value) -> str:
    """A CVSS or an EPSS as text, and empty for the row that has neither: no invented zero."""
    return str(value) if _is_num(value) else ""


def _cves_cell(value) -> str:
    """One CSV cell — quoting is the `csv` module's — with the guard on the value itself, so a
    banner of `=cmd` lands as `'=cmd` and a reader can still read the banner."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in FORMULA_STARTS else text


def _cves_sort_key(row: dict) -> tuple:
    """ip, then port, then the tier order, then CVSS descending — an unknown CVSS last within its
    tier — then the CVE id, so two equal rows still land in one order every time."""
    cvss, port = row.get("cvss"), row.get("port")
    return (report_vulns.addr_key(row.get("device") or ""), port or 0,
            report_vulns.TIERS.index(report_vulns.tier(row)),
            0 if _is_num(cvss) else 1, -(float(cvss) if _is_num(cvss) else 0.0),
            str(row.get("cve") or ""))


def _cves_inventory(run_dir: Path) -> tuple[dict, dict]:
    """This run's inventory as the two lookups the CSV needs: device id to the name that
    inventory gave it (the order the report reads, netbios then rdp then a TLS name then the id),
    and (device, port) to the product string of the service the row matched. A missing or
    unreadable inventory costs the rows their names, not the rows."""
    try:
        devices = json.loads((run_dir / "inventory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        devices = []
    by_id = {d["id"]: d for d in devices if isinstance(d, dict) and "id" in d} \
        if isinstance(devices, list) else {}
    names, products = {}, {}
    for dev_id, d in by_id.items():
        n = d.get("names") or {}
        names[dev_id] = n.get("netbios") or n.get("rdp") or (n.get("tls") or [""])[0] or dev_id
        for p in d.get("ports") or []:
            if isinstance(p, dict):
                products[(dev_id, p.get("port"))] = \
                    p.get("product") or p.get("service") or "unknown"
    return names, products


def cves_csv(run_dir: Path) -> tuple[str | None, str | None]:
    """(csv, refusal): every CVE this run's lookup decided as CSV text — `vulns.json`'s own rows
    and its `ruled_out` rows alike, sorted by ip, port, tier order and CVSS descending — or the
    one line saying why there is no CSV at all: a header over no rows would read as a lookup that
    decided nothing, when this run did no looking up. The tier and the severity band are
    `report_vulns`'s own, a KEV reads `yes` or `no` (`not checked` when the KB was loaded without a
    CISA known-exploited list, NEXT 374), an unknown CVSS and an absent EPSS are empty,
    and the release and fixed version stand on the ruled-out rows alone. `scan export-cves`
    writes the text to stdout or to `--out`; the console's `/cves.csv` route serves it as a
    download; both call this, so the rows are built once."""
    rows = vulns.load_vulns(run_dir)
    # the engine's own name for the file, the one the console's download route reads too
    where = run_dir / vulns.VULNS_JSON
    if rows is None:
        return None, (f"{where}: no CVE results to export — this run wrote no "
                      f"{vulns.VULNS_JSON}")
    if rows is vulns.UNREADABLE:
        return None, (f"{where}: no CVE results to export — this run wrote it "
                      f"and it cannot be read")
    names, products = _cves_inventory(run_dir)
    # NEXT 374: a KB loaded without a CISA known-exploited list answers no row's KEV with "no"
    kev_unlisted = report_plan.kev_list_missing(vulns.load_kb_as_of(run_dir))
    kev_no = report_vulns.KEV_NOT_CHECKED if kev_unlisted else "no"
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CVES_CSV_COLUMNS)
    # NEXT 168 R5 NIT-2: a ruled_out-list row is tiered ruled out (report_vulns.ruled_out_rows); r5c (review fd5ef6d6 NIT-B) the
    # status column keeps the row's own word, so a torn vulns.json still shows what it said
    raw_ruled = [r for r in vulns.load_ruled_out(run_dir) or [] if isinstance(r, dict)]
    checked_ruled = report_vulns.ruled_out_rows(raw_ruled)
    status_of = {id(n): r.get("status") for r, n in zip(raw_ruled, checked_ruled, strict=True)}
    checked = [*rows, *checked_ruled]
    for r in sorted(checked, key=_cves_sort_key):
        dev = str(r.get("device") or "")
        port = r.get("port")
        writer.writerow([_cves_cell(v) for v in (
            dev, names.get(dev, dev), None if port is None else str(port),
            products.get((dev, port), "unknown"), str(r.get("cve") or ""),
            _cves_num(r.get("cvss")), report_vulns.band(r.get("cvss")),
            "yes" if r.get("kev") else kev_no, _cves_num(r.get("epss")),
            report_vulns.tier(r), str(status_of.get(id(r), r.get("status")) or ""),
            r.get("release"), r.get("fixed_version"))])
    return out.getvalue(), None


def cmd_export_cves(args) -> int:
    """`scan export-cves RUN_DIR [--out FILE]`: the CSV of every checked CVE on stdout, or into
    the file --out names. The run folder is only read, so this command takes no site lock (like
    `stats`)."""
    text, error = cves_csv(Path(args.run_dir))
    if error:
        return _refused(error)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


def cmd_import(args) -> int:
    site = load_site(args.site)
    src = Path(args.harness_run)
    # the whole command is under the site lock, taken before `new_run_dir` opens a folder a purge
    # could otherwise find half-written.
    lock, error = _site_lock(runs_dir() / site.name)
    if error:
        return _refused(error)
    try:
        run_dir = new_run_dir(runs_dir() / site.name, datetime.now())
        for name in HARNESS_FILES:
            if (src / name).exists():
                shutil.copy(src / name, run_dir / name)
        # NEXT 361 r1: a harness run from before -omit-raw keeps each hit's raw exchange; this run can become a baseline
        scrub_nuclei_jsonl(run_dir / "nuclei.jsonl")
        hosts = [{"ip": h["ip"], "mac": h.get("mac", ""), "seen_by": h.get("seen_by", "")}
                 for h in json.loads((src / "hosts.json").read_text())]
        (run_dir / "hosts.json").write_text(json.dumps(hosts, indent=1))
        if (run_dir / "ports.xml").exists():
            ports.derive(run_dir)
        if _has_versions_xml(run_dir):
            versions.derive(run_dir)
        # `imported`, never `done`: this run called no scanner of its own, so it can never claim
        # a scan happened (audit item 9). The one stage record it gets is the vulns step below,
        # which did run.
        RunState(id=run_dir.name, range=args.range, profile="imported", started=args.started,
                 scanner_ip=args.scanner_ip, privileged=False, stages={}, state="imported",
                 finished=args.started, site=site.name,
                 engine_commit=engineversion.engine_commit()).save(run_dir)
        table = _oui_table(Path(args.oui) if args.oui else None)
        _vulns_step(run_dir, site.scope(), table)
        done = _analyse(run_dir, site, site.scope(), table, args.range, "imported")
        if done:
            print(summary(run_dir))
        return 0 if done else 1
    finally:
        lock.release()


def _eval_state(result, frozen: bool) -> str:
    """What one case's line says about it: that its frozen answer matched, what moved, or what
    `--freeze` did to the file — and it did nothing to a case whose run had a problem, a problem
    being no answer to freeze."""
    if frozen:
        return ("expected.json rewritten" if not result.problems
                else f"expected.json left alone: {len(result.problems)} problem(s)")
    return (f"{len(result.diffs)} diff(s), {len(result.problems)} problem(s)"
            if result.diffs or result.problems else "matched")


def cmd_eval(args) -> int:
    """`scan eval` (plan Task 20, spec §8d product loop `:483-487`): the corpus under eval/corpus/
    run by scanengine.evalcorpus, in this process, over each case's own raw files and its own scope,
    against config/rules.yml with no site rules — no site, no range, no tool, no lock, nothing under
    a runs root. Every number is the product's own answer, so a rule edit that moves one count fails
    here before it fails in a client's report.

    One line per key whose answer moved, printed exactly as the harness writes it, so it can go
    straight into the commit message of the change that moved it; 1 when anything moved or a case
    could not be compared, 0 when every case matched. A refusal — a name that is no case, a corpus
    with no case in it, a case folder with no raw files, a fixture that is not JSON — is one line on
    stderr and exit 2 like every other refusal here, because an evaluation over nothing is not an
    evaluation that passed."""
    root = Path(args.root) if args.root else evalcorpus.corpus_root()
    results = evalcorpus.run_cases(args.case, root=root)
    diffs = problems = 0
    for result in results:
        for line in (*result.problems, *result.diffs):
            print(line)
        if args.freeze:
            evalcorpus.freeze(root / result.case, result)
        print(f"eval {result.case}: {_eval_state(result, args.freeze)}")
        diffs += len(result.diffs)
        problems += len(result.problems)
    print(f"eval: {len(results)} case(s), {diffs} diff(s), {problems} problem(s)")
    return 1 if diffs or problems else 0


def _new_site(args) -> Path:
    """The site folder `scan site new`'s flags describe, every flag left out given its default
    (Z0.4): the display name is the name, the timezone this host's (UTC, with a note, when it
    cannot be read), the templates `~/nuclei-templates`, no SIEM. `scan quickstart` makes its site
    through here too."""
    timezone = args.timezone
    if timezone is None:
        timezone, note = onboarding.host_timezone()
        if note:
            print(f"note: {note}")
    draft = onboarding.SiteDraft(name=args.name, display_name=args.display_name or args.name,
                                 timezone=timezone, siem_type=args.siem or onboarding.DEFAULT_SIEM,
                                 nuclei_templates=(args.nuclei_templates
                                                   or onboarding.DEFAULT_NUCLEI_TEMPLATES),
                                 siem_host=args.siem_host, credential_file=args.credential_file,
                                 report_org=args.report_org, report_footer=args.report_footer,
                                 created=datetime.now().astimezone().isoformat(timespec="seconds"))
    return onboarding.new_site(sites_dir(), draft)     # where sites live, read at call time


def cmd_site_new(args) -> int:
    """`scan site new` (spec §8d step 1): the draft these flags carry, written as a site folder made
    from the committed example, then the commands that finish the job — printed in the order that
    works: `scan quickstart` for a free/internal site first, then the managed path, where nobody
    writes an engagement over a scope they are about to rewrite."""
    d = _new_site(args)
    print(d)
    for line in onboarding.next_steps(d):
        print(line)
    return 0


TOKEN_MISMATCH = "the token does not match: the screen changed"   # TOKEN_CHANGED's first half
QUICKSTART_STOPPED = "no acknowledgement written; nothing scanned"


def _acknowledge(site: Site, network: scopeprop.Network, token: str | None, *, label: str,
                 again: str, scans: bool = False, out: dict | None = None,
                 extra: tuple[str, ...] = ()) -> int:
    """`scan site authorise`'s screen and write, for `scan quickstart` too: one
    `authorisation.snapshot` read after the scope is written, its `screen` printed, and only that
    snapshot's token acknowledges (ONECLICK-4). 0 = acknowledged; 2 = stopped, nothing written,
    with the exact command to type next (`again`, then `--i-am-authorised TOKEN`). A gateway known
    by address but not yet by MAC gets the retry line and no token [R2:N4], an unread default route ROUTE_UNREAD and
    no token (NEXT 433). `scans` says the
    caller would scan next, so a stop says nothing was scanned either. `out` (quickstart --json)
    gets the screen's lines, the values the token hashes, the preset label and, only when this call
    stops to ask, the token it will check on the next call; and the file when one is written. `extra`
    is shown, and put in `screen.lines`, just before the token line: words only, never hashed (the
    `widened:` line of `--site-per-network`)."""
    if network.gateway_ip is not None and network.gateway_mac is None:
        return _refused(f"{label}: {authorisation.GATEWAY_RETRY}")   # no token for half a read
    if authorisation.route_unread(network):
        return _refused(f"{label}: {authorisation.ROUTE_UNREAD}")    # NEXT 433: no token for an unread route
    snap = authorisation.snapshot(site, network)     # one read: what the screen prints is what is hashed
    lines = authorisation.screen(site, network, snap)
    if extra:
        at = len(lines) - 1 if lines and lines[-1].lstrip().startswith("token:") else len(lines)
        lines = [*lines[:at], *extra, *lines[at:]]
    for line in lines:
        print(line)
    token_now = snap.token
    if out is not None:          # the same snapshot as the lines: the object and the screen agree
        out["screen"] = {"lines": lines, "binds": snap.hashed(), "preset": snap.preset,
                         "token": None}
        if token != token_now:   # this call stops and asks: the token the next call checks
            out["screen"]["token"] = token_now
    if token is None:
        if scans:
            return _refused(f"{label}: {QUICKSTART_STOPPED}; to acknowledge this network and "
                            f"scan it, run {again} --i-am-authorised {token_now}")
        return _refused(f"{label}: nothing written; to acknowledge, run {again} "
                        f"--i-am-authorised {token_now}")
    if token != token_now:
        if scans:       # one instruction: the caller's own line, not TOKEN_CHANGED's
            return _refused(f"{label}: {TOKEN_MISMATCH}; {QUICKSTART_STOPPED}. "
                            f"To acknowledge the screen above, run {again} --i-am-authorised "
                            f"{token_now}")
        return _refused(f"{label}: {authorisation.TOKEN_CHANGED}; nothing written")
    dropped = authorisation.previous_version(site)    # another version's file is replaced whole
    # `acknowledge` takes its own snapshot and refuses unless it hashes to this same token
    authorisation.acknowledge(site, network, token=token, now=datetime.now().astimezone())
    if dropped is not None:
        print(f"replaced a version-{dropped} acknowledgement: its networks need acknowledging again")
    print(f"acknowledged: {authorisation.ack_path(site)}")
    if out is not None:
        out["acknowledged"] = str(authorisation.ack_path(site))
    return 0


def cmd_site_authorise(args) -> int:
    """`scan site authorise` (D-24a): show this host's network as the site's scope.allow names it,
    the statement and the token; only `--i-am-authorised TOKEN` with that token writes the site's
    one acknowledgement of it. Every refusal is one line and exit 2, with nothing written."""
    site = load_site(args.site)
    refusal = authorisation.site_refusal(site)
    if refusal:
        return _refused(f"site authorise: {refusal}")
    allow = load_cidrs(site.dir / "scope.allow")
    if len(allow) != 1:
        return _refused(f"site authorise: scope.allow holds {len(allow)} networks; acknowledge one "
                        f"network: run scan scope propose --site {site.name} --write")
    proposal = scopeprop.propose(*scopeprop.read_host())
    network = next((n for n in proposal.networks if n.cidr == str(allow[0])), None)
    if network is None:
        on = ", ".join(n.cidr for n in proposal.networks) or "no network it could scan"
        return _refused(f"site authorise: scope.allow's {allow[0]} is not a network this machine is "
                        f"on now ({on}): run scan scope propose --site {site.name} --write")
    return _acknowledge(site, network, args.i_am_authorised, label="site authorise",
                        again=f"scan site authorise --site {site.name}")


ONE_NETWORK = onboarding.ONE_NETWORK      # ONECLICK-2 F


def _gateway_text(n: scopeprop.Network) -> str:
    if n.gateway_mac:
        return f"{n.gateway_ip} ({n.gateway_mac.lower()})"
    if n.gateway_ip:
        return f"{n.gateway_ip}: {authorisation.GATEWAY_RETRY}"
    if authorisation.route_unread(n):
        return f"none recorded: {authorisation.ROUTE_UNREAD}"
    # ONECLICK-3: allowed, and what it costs; ONECLICK-4 (c): and why
    return f"none recorded: {scopeprop.NO_GATEWAY_COST} (why: {n.no_gateway_reason})"


def cmd_scope_propose(args, host_texts: tuple[str, str, str] | None = None,
                      show_next: bool = True) -> int:
    """`scan scope propose` (Z0.1): the network this machine is on, read from its own interfaces and
    gateway, shown with what was left out and why and the discover estimate; `--write` makes it the
    site's scope.allow (`onboarding.write_proposed_scope`). It shows no token: the token is printed
    only where it is checked (ONECLICK-4 (d), pen ruling), on `scan site authorise`'s own screen, which
    shows every value it hashes; the `next:` line points there. Nobody types a range (D-25): `--remove` can only drop a proposed network.
    One network per run for now (ONECLICK-2 F). What it shows is printed here and nowhere else.
    `host_texts` is a caller's own read of this host (`scan quickstart` reads it once for the
    proposal and its screen); `show_next=False` leaves the `next:` line to that caller."""
    site = load_site(args.site)
    proposal = scopeprop.propose(*(host_texts if host_texts is not None else scopeprop.read_host()))
    proposed = [n.cidr for n in proposal.networks]
    for cidr in args.remove:
        if cidr not in proposed:
            return _refused(f"scope propose: --remove {cidr} is not in the proposal "
                            f"({', '.join(proposed) or 'no network'}); nothing written")
    networks = [n for n in proposal.networks if n.cidr not in args.remove]
    notes = list(proposal.notes)
    if len(networks) > 1:
        notes.append(ONE_NETWORK)
    # the template or a managed site (D-26 [R:M6]) holds no proposed scope and no acknowledgement
    site_refusal = authorisation.site_refusal(site)
    if site_refusal:
        notes.append(site_refusal)
    # where `next:` may point at `scan site authorise`: one network, a site that can be acknowledged,
    # and a whole gateway read (half a read is a retry [R2:N4]; an unread default route is ROUTE_UNREAD, NEXT 433)
    authorisable = (len(networks) == 1 and not site_refusal
                    and not (networks[0].gateway_ip and not networks[0].gateway_mac)
                    and not authorisation.route_unread(networks[0]))
    refusal, written, unchanged, replaced = None, False, False, []
    if not networks:
        refusal = ("every proposed network was removed: no network to write" if proposal.networks
                   else onboarding.NO_NETWORK)
    elif args.write:
        refusal = site_refusal or (ONE_NETWORK if len(networks) > 1 else None)
        if refusal is None:
            files = [site.dir / f for f in ("scope.allow", "scope.deny", "scope.fragile")]
            before = [f.read_bytes() if f.exists() else None for f in files]
            try:
                old = [str(c) for c in load_cidrs(files[0])]
            except ValueError:
                old = []                    # a hand file that does not load: only --replace gets here
            template_allow = onboarding.TEMPLATE_DIR / "scope.allow"
            if before[0] is not None and template_allow.is_file() and before[0] == template_allow.read_bytes():
                old = []                    # the template's own documentation line is nobody's scope: not `replaced` (NEXT 102)
            try:
                onboarding.write_proposed_scope(site.dir, tuple(n.cidr for n in networks),
                                                replace=args.replace)
            except onboarding.OnboardingError as exc:
                refusal = str(exc)
            else:
                unchanged = before == [f.read_bytes() if f.exists() else None for f in files]
                written = not unchanged
                replaced = old if old != [n.cidr for n in networks] else []
    # NEXT 272: read after the write, so the deny is the run's own; quickstart passes its --profile (review b3fd9efe MINOR-2)
    keys = _estimate_keys(networks, site, getattr(args, "profile", QUICKSTART_PROFILE))
    estimate_text = keys["discover_estimate"]
    args.replaced = replaced                  # what the write took out of scope.allow (the template's own line aside), for quickstart
    # the --json object, also kept on args for `scan quickstart --json` (which prints its own)
    args.proposal = {"site": site.name,
                     "networks": [{**asdict(n), "gateway_mac": n.gateway_mac and n.gateway_mac.lower()}
                                  for n in networks],
                     "removed": [c for c in proposed if c in args.remove],
                     "excluded": [{"interface": what, "reason": why}
                                  for what, why in proposal.excluded],
                     "notes": notes, **keys,
                     "written": written, "unchanged": unchanged, "replaced": replaced}

    if args.json:      # one object on stdout, for the console (UX1) [R:S12]; a refusal goes to stderr
        print(json.dumps(args.proposal, indent=1))
    else:
        print(f"site {site.name}: the network this machine is on, proposed as its scope.allow")
        for n in networks:
            print(f"  network:  {n.cidr} on {n.iface} (this machine {n.scanner_ip}), "
                  f"{n.address_count} addresses")
            print(f"            gateway: {_gateway_text(n)}")
        for cidr in (c for c in proposed if c in args.remove):
            print(f"  removed:  {cidr} (--remove)")
        for what, why in proposal.excluded:
            print(f"  excluded: {what}: {why}")
        for note in notes:
            print(f"  note:     {note}")
        if networks:
            print(f"  discover estimate: {estimate_text}")
            print(f"  ports estimate: {prestart.words(keys)}")
            if keys.get("time_budget_words"):
                print(f"  time budget: {keys['time_budget_words']}")
        if replaced:
            print(f"replaced: {', '.join(replaced)}")
        if written:
            print(f"written: {site.dir / 'scope.allow'}")
        if unchanged:
            print(f"unchanged: {site.dir / 'scope.allow'} already holds this proposal")
        if authorisable and refusal is None and show_next:   # its screen shows the binds and token
            done = written or unchanged
            print(f"next: {'' if done else f'scan scope propose --site {site.name} --write, then '}"
                  f"scan site authorise --site {site.name}")
    return _refused(f"scope propose: {refusal}") if refusal else 0


QUICKSTART_SITE = "local"             # Z0.4: the site a machine that has none scans as
QUICKSTART_PROFILE = "standard"


def _quickstart_line(args, *removed: str) -> str:
    """The exact `scan quickstart` line that repeats this one (its site, a profile other than the
    default, every --remove, plus `removed`), for a stop to print as what to type next."""
    parts = ["scan", "quickstart"]
    parts += ["--site-per-network"] if args.site_per_network else ["--site", args.site]
    if args.profile != QUICKSTART_PROFILE:
        parts += ["--profile", args.profile]
    for cidr in dict.fromkeys([*args.remove, *removed]):          # each once, in order
        parts += ["--remove", cidr]
    if getattr(args, "new_site", False):
        parts += ["--new-site"]
    if getattr(args, "use_site", None):
        parts += ["--use-site", args.use_site]
    return " ".join(parts)


@contextlib.contextmanager
def _stdout_to_stderr():
    """Everything written to stdout inside, by Python or by any child process that inherits fd 1,
    goes to stderr instead, so `scan quickstart --json` can promise one object on stdout and nothing
    else, whatever the chained commands and the run's tools print."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1)
    try:
        os.dup2(2, 1)
        with contextlib.redirect_stdout(sys.stderr):
            yield
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(saved, 1)
        os.close(saved)


def cmd_quickstart(args) -> int:
    """`scan quickstart`; with `--json`, the same steps with every line they print sent to stderr
    and one object on stdout at exit (NEXT 68; contract in
    docs/superpowers/specs/2026-11-24-quickstart-json.md). The object reports, it never decides:
    the exit code is the gate, and `screen.token` appears only when this call stopped to ask, the
    token the next call (`--i-am-authorised`) checks against a fresh snapshot (ONECLICK-4 (d)).
    A ValueError or OSError (main()'s one-line refusals) still gives the object; any other error
    gives none, and a caller reads no object as a failure."""
    global _REFUSALS
    if args.site is None and not args.site_per_network:
        args.site = QUICKSTART_SITE              # the old path's default, resolved before anything reads it
    if not args.json:
        return _quickstart(args, None)
    out = {"status": "refused", "site": None if args.site_per_network else args.site, "profile": args.profile,
           "site_created": False, "proposal": None, "choices": [], "asked_again": [],
           "screen": None, "again": None, "acknowledged": None, "widened": None,
           "run_id": None, "run_dir": None, "report": None}
    if args.site_per_network:                    # QSPN-KEYS-25N: on every flag-mode object, on none without
        out.update(cover=None, cover_new=None)
    real = sys.stdout
    _REFUSALS = refusals = []
    try:
        with _stdout_to_stderr():
            try:
                rc = _quickstart(args, out)
            except (ValueError, OSError) as exc:
                rc = _refused(f"scan: {exc}")
    finally:
        _REFUSALS = None
    out.update(rc=rc, refusals=refusals)
    print(json.dumps(out, indent=1), file=real)
    return rc


def _quickstart(args, out: dict | None) -> int:
    """`scan quickstart` (Z0.4 one path): from a machine with no site to a report, by the commands
    that already exist and no gate of its own (plan Task 6):

    1. the site, made by `scan site new`'s own half with every default when it does not exist;
    2. `scan scope propose --write` from one read of this host (`--replace` never implied, so a
       scope.allow whose first line is not PROPOSED_MARK stops here); the template's example deny and fragile lines are cut
       there, and nothing is added to them (QA-ZERO-KNOW-1);
    3. acknowledged, and `check_ack` finds nothing changed: straight on, never asked per scan
       (D-24a), unless the write undid a hand narrowing (every CIDR it replaced lies strictly inside
       the new network): then one stop, so the widening is seen (pen ruling). Otherwise `scan site authorise`'s screen from one snapshot taken after the write,
       and exit 2 with the exact line to type unless `--i-am-authorised` is that snapshot's token;
    4. `scan run` in free mode, whose own gate judges the acknowledgement again, runs the doctor
       and re-reads the environment;
    5. the report's path.
    `out` is the --json object (`cmd_quickstart`), filled as the steps go; None prints text only.
    A `--run-id` is checked before anything is written and passed to `scan run` unchanged."""
    if args.run_id is not None and not run_id_ok(args.run_id):
        return _refused(f"quickstart: run id {args.run_id!r} is not a run id: 20261112_145000, "
                        f"or 20261112_145000-2; nothing written")
    if args.site_per_network:
        return _site_per_network(args, out)
    if args.use_site is not None or args.new_site:
        if out is not None:
            out["site"] = None                   # no site is named by a refusal of the flag's own follow-ups
        return _refused("quickstart: --use-site and --new-site belong to --site-per-network; nothing written")
    # minor 1 (review): before the site is made, so "nothing written" holds for a new site too
    if args.run_id is not None and (runs_dir() / args.site / args.run_id).exists():
        return _refused(f"quickstart: run {args.run_id} already exists under "
                        f"{runs_dir() / args.site}; nothing written")
    if not (sites_dir() / args.site).exists():
        d = _new_site(build_parser().parse_args(["site", "new", args.site]))
        print(f"site {args.site}: created {d}")
        if out is not None:
            out["site_created"] = True
    site = load_site(args.site)
    host = scopeprop.read_host()          # one read: the proposal, its write and the screen
    proposed = scopeprop.propose(*host).networks
    networks = [n for n in proposed if n.cidr not in args.remove]
    argv = ["scope", "propose", "--site", args.site, "--write"]
    for cidr in args.remove:
        argv += ["--remove", cidr]
    propose_args = build_parser().parse_args(argv)
    propose_args.profile = args.profile       # review b3fd9efe MINOR-2: the figure is the profile this Start runs
    rc = cmd_scope_propose(propose_args, host_texts=host, show_next=False)
    if out is not None:
        out["proposal"] = getattr(propose_args, "proposal", None)
    if rc:
        # ONECLICK-2 F: one line per choice, only when every --remove was a proposed network (an
        # unknown one is propose's own refusal, said alone)
        known = set(args.remove) <= {n.cidr for n in proposed}
        if len(networks) > 1 and known and authorisation.site_refusal(site) is None:
            for keep in networks:
                others = [n.cidr for n in networks if n is not keep]
                print(f"quickstart: to scan {keep.cidr}, run {_quickstart_line(args, *others)}",
                      file=sys.stderr)
                if out is not None:   # the console offers these; each --remove is a proposed CIDR
                    out["choices"].append({"cidr": keep.cidr, "remove": [*args.remove, *others]})
            if out is not None:
                out["status"] = "choose"
        return rc
    (network,) = networks                 # propose wrote exactly this one network
    reasons = []                          # why a site acknowledged before is asked again
    try:
        ack = authorisation.load_acknowledgement(site)
    except authorisation.AuthorisationError as exc:
        if authorisation.previous_version(site) is None:
            raise                         # edited, unreadable, copied: a refusal, as in scan run
        ack, reasons = None, [str(exc)]   # another engine's file: replaced whole by a new one
    problems = authorisation.check_ack(ack, site, network)
    if ack is not None:
        # the half read and the unread route are _acknowledge's own refusal lines, never a reason to ask
        reasons += [p for p in problems if p not in authorisation.ACK_OWN_REFUSALS]
    if problems:
        for reason in reasons:
            print(f"quickstart: asks again: {reason}")
        if out is not None:
            out["asked_again"] = list(reasons)
        rc = _acknowledge(site, network, args.i_am_authorised, label="quickstart",
                          again=_quickstart_line(args), scans=True, out=out)
        if rc:
            if out is not None and (out["screen"] or {}).get("token"):
                out["status"], out["again"] = "ask", _quickstart_line(args)
            return rc
    else:
        new = ipaddress.IPv4Network(network.cidr)
        held = [ipaddress.IPv4Network(c) for c in getattr(propose_args, "replaced", [])]
        if any(h.subnet_of(new) and h != new for h in held):
            # pen ruling: the write undid a narrowing (by hand, or an earlier smaller netmask), in
            # whole or in part; say so once, scan nothing. Quickstart writes one line, so a move
            # between acknowledged networks (nothing replaced lies inside the new one) never stops
            was = ", ".join(map(str, held))
            if out is not None:   # its own status: a console shows was -> now and waits for a click
                out["status"] = "widened"
                out["widened"] = {"was": [str(h) for h in held], "now": str(new)}
            return _refused(f"quickstart: scope.allow held {was} and now holds all of {new}; "
                            f"nothing scanned. Run the same line again to scan {new}; if you "
                            f"narrowed it by hand and want only {was}, put {was} back in "
                            f"scope.allow, delete its first line, then use scan run --site {site.name}")
        if args.i_am_authorised is not None:
            print("already acknowledged: --i-am-authorised not used")
    return _run_and_report(args, out, args.site)


def _run_and_report(args, out: dict | None, site_name: str) -> int:
    """Step 4-5 of quickstart for `site_name`: `scan run` in free mode (its own gate judges the
    acknowledgement again), then the report's path."""
    argv = ["run", "--site", site_name, "--profile", args.profile]
    if args.run_id is not None:
        argv += ["--run-id", args.run_id]
    run = build_parser().parse_args(argv)
    try:
        rc = cmd_run(run)
    finally:     # review S-2: a run folder that exists is reported even when cmd_run raises
        run_dir = getattr(run, "run_dir", None)   # set by cmd_run once its run folder exists
        if run_dir is not None and out is not None:   # "ran" = a run folder exists; rc says how
            html = run_dir / "report.html"
            out.update(status="ran", run_id=run_dir.name, run_dir=str(run_dir),
                       report=str(html) if html.is_file() else None)
    if run_dir is not None:
        html = run_dir / "report.html"
        print(f"report: {html}" if html.is_file() else f"no report in {run_dir}: its run.json says why")
    return rc


def _estimate_keys(networks, site, profile: str = QUICKSTART_PROFILE) -> dict:
    """The proposal's estimate keys: the discover line and NEXT 272's ports keys, from `site`'s own intensity, scope.deny,
    extra ports and rules (None: no site, the default intensity and none of those). One helper for scope propose, the
    siteless proposal and quickstart's existing-site asks (review b3fd9efe MUST-1), so a screen never shows a figure other
    than the one its run bills. The discover line keeps address_count, as scope propose always gave it."""
    intensity = site.intensity if site is not None else DEFAULT_INTENSITY
    resolved, _ = resolve_intensity(intensity)
    seconds = estimate.estimate("discover", {"targets": sum(n.address_count for n in networks)}, resolved)
    deny = []
    if site is not None:
        try:                                  # the sweep's own count leaves every deny address out
            deny = load_cidrs(site.dir / "scope.deny")
        except ValueError:
            deny = []                         # the site refused such a file before here; never a smaller count
    bound = prestart.ports_bound([(n.cidr, n.scanner_ip, n.address_count) for n in networks], deny=deny,
                                 intensity=intensity, ports_extra=site.ports_extra() if site is not None else (),
                                 site_rules=site.rules_file() if site is not None else None,
                                 naabu=tools.find("naabu") is not None, config_dir=CONFIG, profile=profile)
    # NEXT 277: the site's time budget beside the figure ({} with no site or no budget); it never blocks Start
    budget = prestart.budget_words(bound, seconds, site.time_budget_s if site is not None else None)
    return {"discover_estimate_s": seconds,
            "discover_estimate": estimate.duration_text(seconds) if seconds is not None else "unknown", **bound, **budget}


def _siteless_proposal(proposal, remove, profile: str = QUICKSTART_PROFILE) -> dict:
    """`scan scope propose --json`'s object built with no site (spec §6.1): the default intensity for the
    discover estimate, `site` null, nothing written. For `choose` and the 0-network refusal; an existing site's
    ask then swaps in that site's estimate keys (_scan_site), `site` still null."""
    networks = [n for n in proposal.networks if n.cidr not in remove]
    notes = list(proposal.notes) + ([ONE_NETWORK] if len(networks) > 1 else [])
    return {"site": None,
            "networks": [{**asdict(n), "gateway_mac": n.gateway_mac and n.gateway_mac.lower()}
                         for n in networks],
            "removed": [n.cidr for n in proposal.networks if n.cidr in remove],
            "excluded": [{"interface": what, "reason": why} for what, why in proposal.excluded],
            "notes": notes, **_estimate_keys(networks, None, profile),
            "written": False, "unchanged": False, "replaced": []}


def _site_per_network(args, out: dict | None) -> int:
    """`scan quickstart --site-per-network`, (spec §3-§5): detection first (steps 1-5), nothing is written until
    one network is chosen; then the cover scan and the chosen site (`_cover_ask`, `_scan_site`). Every call
    that would scan stops at its own screen and token. The run-id SHAPE was checked by the caller."""
    if args.site is not None:
        return _refused("quickstart: choose one of --site and --site-per-network; nothing written")
    if args.use_site is not None and args.new_site:
        return _refused("quickstart: --use-site and --new-site exclude each other; nothing written")
    if args.use_site is not None and not NAME_RE.fullmatch(args.use_site):
        return _refused(f"quickstart: --use-site {args.use_site!r} is not a site name; nothing written")
    host = scopeprop.read_host()                      # one read: the proposal, and the screen later
    proposal = scopeprop.propose(*host)
    proposed = [n.cidr for n in proposal.networks]
    for cidr in args.remove:
        if cidr not in proposed:
            return _refused(f"scope propose: --remove {cidr} is not in the proposal "
                            f"({', '.join(proposed) or 'no network'}); nothing written")
    networks = [n for n in proposal.networks if n.cidr not in args.remove]
    if out is not None:
        out["proposal"] = _siteless_proposal(proposal, args.remove, args.profile)
    if not networks:
        return _refused("scope propose: " + ("every proposed network was removed: no network to write"
                                             if proposal.networks else onboarding.NO_NETWORK))
    if len(networks) > 1:
        for keep in networks:
            others = [n.cidr for n in networks if n is not keep]
            print(f"quickstart: to scan {keep.cidr}, run {_quickstart_line(args, *others)}", file=sys.stderr)
            if out is not None:
                out["choices"].append({"cidr": keep.cidr,
                                       "remove": list(dict.fromkeys([*args.remove, *others]))})
        if out is not None:
            out["status"] = "choose"
        return _refused(f"scope propose: {ONE_NETWORK}")
    (network,) = networks
    if network.gateway_ip is not None and network.gateway_mac is None:
        return _refused(f"quickstart: {authorisation.GATEWAY_RETRY}")      # no stable key for half a read
    if authorisation.route_unread(network):
        return _refused(f"quickstart: {authorisation.ROUTE_UNREAD}; nothing written")   # before any site is made
    if args.run_id is not None:
        taken = next(iter(sorted(runs_dir().glob(f"*/{args.run_id}"))), None)
        if taken is not None:
            return _refused(f"quickstart: run {args.run_id} already exists under {taken.parent}; "
                            f"nothing written")
    try:
        sitekey.site_key(network.cidr, network.gateway_mac)   # a gateway that is not a MAC: refused here, named
    except ValueError:
        return _refused(f"quickstart: the gateway's link-layer address {network.gateway_mac!r} is not a "
                        f"MAC address; nothing written")
    try:
        items = sitecover.covering_sites(sites_dir(), runs_dir(), network)
        selection = sitecover.select(items, network)
    except sitecover.CoverRefused as exc:
        if out is not None:
            out["site"] = exc.site or None
        return _refused(f"quickstart: {exc}")
    if args.new_site:                # the user chose a new site: other coverers are ignored, a managed one is not
        selection = sitecover.Selection("refused", site=min(i.site for i in items if i.managed),
                                        reason="a managed site covers this network") \
            if any(i.managed for i in items) else sitecover.Selection("none")
    if selection.kind == "refused":
        if out is not None:
            out["site"] = selection.site
        return _refused(f"quickstart: {selection.reason}; nothing written")
    notes: tuple[str, ...] = ()
    free = None                      # the key, computed once when --use-site no longer applies
    if args.use_site is not None and not (selection.kind == "exact" and selection.winner.site == args.use_site):
        listed = {i.site for i in selection.items} if selection.kind == "list" else set()
        if args.use_site not in listed:
            # on the none path too: a --use-site that no longer applies is never silently replaced by a scan of another site, and its
            # token is never carried into the scan that replaces it: the call stops on the screen it shows
            note = f"--use-site {args.use_site} not used: it does not cover this network now"
            dropped = {**vars(args), "use_site": None, "i_am_authorised": None}
            if selection.kind == "exact":
                if args.use_site not in {i.site for i in selection.others}:   # no such covering site: choose again
                    return _cover_ask(args, out, host, network, sitecover.order_items(selection.items), note=note)
                notes = (f"--use-site {args.use_site} not used: site {selection.winner.site} is the confirmed "
                         f"site for this network and gateway",)
                args = argparse.Namespace(**dropped)
            elif selection.kind == "none":                    # nothing to list: the normal screen, line without it
                free = sitekey.free_key(sites_dir(), runs_dir(), network.cidr, network.gateway_mac)   # once, reused below
                if args.use_site != free:
                    notes = (note,)
                    args = argparse.Namespace(**dropped)
    if selection.kind == "list":
        return _cover_ask(args, out, host, network, selection.items,
                          note=(f"--use-site {args.use_site} not used: it is not one of the sites listed now"
                                if args.use_site is not None and args.use_site not in {i.site for i in selection.items}
                                else None))
    if selection.kind == "exact":    # the one confirmed site for this network and gateway: used as it stands
        w = selection.winner
        also = tuple(line for i in selection.others for line in (
            f"  also covers this network, not used: {i.site} ({', '.join(i.allow) or 'unreadable'})",
            *_warning(i, set(w.deny), set(w.fragile))))
        return _scan_site(args, out, host, network, selection.winner.site, write_scope=False, extra=also, notes=notes)
    key = free or sitekey.free_key(sites_dir(), runs_dir(), network.cidr, network.gateway_mac)
    if key is None:
        return _refused(f"quickstart: too many sites for this network ({sitekey.MAX_N + 1} keys are in "
                        f"use); nothing written")
    created = not (sites_dir() / key).exists()
    if created:
        d = _new_site(build_parser().parse_args(
            ["site", "new", key, "--display-name", f"Network {network.cidr}"]))
        print(f"site {key}: created {d}")
        if out is not None:
            out["site_created"] = True
    return _scan_site(args, out, host, network, key, write_scope=True, cover_items=items, notes=notes)


def _cover_ask(args, out: dict | None, host, network, items, note: str | None = None) -> int:
    """The cover ask (spec §4.3): every covering site listed with its own "use" and token, plus new site
    and cancel; one `ask`, `screen.token` null. `--use-site NAME` with that site's own fresh token scans
    that site as it stands; anything else (a stale token, another site's token, an unlisted name, a plain
    --i-am-authorised) answers this ask again: no scan, no acknowledgement, nothing written."""
    base = _quickstart_line(argparse.Namespace(**{**vars(args), "new_site": False, "use_site": None}))
    cover, lines, reasons, tokens = [], [], ([note] if note else []), {}
    for it in items:
        when = it.created[:16].replace("T", " ") + (" (modified)" if it.created_kind == "modified" else "")
        scan = it.last_scan[:16].replace("T", " ") if it.last_scan else "none"
        lines += [f"site {it.site} ({it.display_name}, created {when}, last scan {scan}) already covers "
                  f"this network",
                  f"  its own scope applies as it stands: scope.allow {', '.join(it.allow) or 'unreadable'}, "
                  f"scope.deny {plural(it.deny_lines, 'line')}, scope.fragile {plural(it.fragile_lines, 'line')}",
                  "  nothing is written to it"]
        use = None
        if it.use_ok:
            site = load_site(it.site)
            try:
                snap = authorisation.snapshot(site, network)
                ack = None if it.ack_note else authorisation.load_acknowledgement(site)
            except authorisation.AuthorisationError as exc:
                if out is not None:
                    out["site"] = it.site
                return _refused(f"quickstart: site {it.site}: {exc}")
            lines += authorisation.screen(site, network, snap)
            tokens[it.site] = snap.token
            use = {"again": f"{base} --use-site {it.site} --i-am-authorised {snap.token}",
                   "token": snap.token, "binds": snap.hashed()}
            if it.ack_note:                    # an older engine's file: asked again, as on the old path
                reasons.append(f"{it.site}: {it.ack_note}")
            if ack is not None:
                reasons += [f"{it.site}: {p}" for p in authorisation.check_ack(ack, site, network)
                            if p not in authorisation.ACK_OWN_REFUSALS]
        else:
            lines.append(f"  cannot be used: {it.why}")
        cover.append({"site": it.site, "display_name": it.display_name, "created": it.created,
                      "created_kind": it.created_kind, "last_scan": it.last_scan, "why": it.why,
                      "scope": {"allow": list(it.allow), "deny_lines": it.deny_lines,
                                "fragile_lines": it.fragile_lines}, "use": use})
    if args.use_site is not None and tokens.get(args.use_site) is not None \
            and args.i_am_authorised == tokens[args.use_site]:
        return _scan_site(args, out, host, network, args.use_site, write_scope=False)
    can_make = sitekey.free_key(sites_dir(), runs_dir(), network.cidr, network.gateway_mac) is not None
    cover_new = {"again": f"{base} --new-site"} if can_make else None
    lines.append(f"new site: a new site for this network: {base} --new-site" if can_make else
                 "no more sites can be made for this network: use one of the sites above "
                 "(scan run --site <name>), or remove an old site")
    lines.append("cancel: do nothing; nothing has been written")
    for line in lines:
        print(line)
    for reason in reasons:
        print(f"quickstart: asks again: {reason}")
    if out is not None:
        out.update(status="ask", cover=cover, cover_new=cover_new, asked_again=list(reasons), again=None,
                   screen={"lines": lines, "binds": None, "preset": None, "token": None})
    return _refused(f"quickstart: {len(items)} site(s) already cover this network: choose one, or make a "
                    f"new site; nothing scanned")


def _scope_bytes(site_dir: Path) -> tuple:
    """The bytes of the three scope files a call can write (None for a missing one)."""
    return tuple((site_dir / f).read_bytes() if (site_dir / f).is_file() else None
                 for f in ("scope.allow", "scope.deny", "scope.fragile"))


def _warning(item, own_deny: set, own_fragile: set) -> list[str]:
    """`warning:` for the lines a covering site holds that this site lacks (set difference); none when
    it lacks nothing. Never hashed: the site's own confirmed scope is what is used."""
    deny = [c for c in item.deny if c not in own_deny]
    fragile = [c for c in item.fragile if c not in own_fragile]
    if not (deny or fragile):
        return []
    return [f"  warning:   site {item.site} holds deny {', '.join(deny) or 'none'} and fragile "
            f"{', '.join(fragile) or 'none'}: not applied to this site, whose own scope is used"]


def _scan_site(args, out: dict | None, host, network, name: str, *, write_scope: bool,
               extra: tuple[str, ...] = (), cover_items=(), notes: tuple[str, ...] = ()) -> int:
    """From a chosen site on (spec §5): the scope is written only for a site we made (`write_scope`; a
    covering site is used as it stands), the call ALWAYS shows the screen and stops unless the token
    is that screen's own, and only then runs. `site` is set in the object the moment it is known."""
    if out is not None:
        out["site"] = name
    site = load_site(name)
    if not write_scope and out is not None and isinstance(out.get("proposal"), dict):
        # review b3fd9efe MUST-1: an existing site (the exact winner, --use-site) is scanned as it stands: its screen shows
        # that site's own figure (its intensity, deny, extras and rules), never the siteless one; proposal.site stays null
        out["proposal"].update(_estimate_keys([network], site, args.profile))
    held = []
    wrote = False                  # this call's own writes changed scope bytes: it never accepts a token
    if write_scope:
        before = _scope_bytes(site.dir)
        if not sitekey.holds_lines(site.dir):
            # QSPN-COVER-SCOPE-25N / QSPN-DRAFT-25N: a site with no deny or fragile lines of its own (just made,
            # or never unioned) starts with every covering site's lines, each labelled with its source. Written
            # BEFORE propose, so a call that dies after this keeps it; a draft that holds lines is reused as is.
            union: dict[str, dict[str, list[str]]] = {"scope.deny": {}, "scope.fragile": {}}
            for it in cover_items:
                for fname, lines in (("scope.deny", it.deny), ("scope.fragile", it.fragile)):
                    for cidr in lines:
                        union[fname].setdefault(cidr, []).append(it.site)
            sitekey.write_union(site.dir, union)
            extra = (*extra, *(f"  copied:    {kind} {cidr} (from site {', '.join(sorted(set(src)))})"
                               for kind, fname in (("deny", "scope.deny"), ("fragile", "scope.fragile"))
                               for cidr, src in sorted(union[fname].items(),
                                                       key=lambda kv: ipaddress.IPv4Network(kv[0]))))
        argv = ["scope", "propose", "--site", name, "--write"]
        for cidr in args.remove:
            argv += ["--remove", cidr]
        propose_args = build_parser().parse_args(argv)
        propose_args.profile = args.profile   # review b3fd9efe MINOR-2
        rc = cmd_scope_propose(propose_args, host_texts=host, show_next=False)
        if out is not None:
            out["proposal"] = getattr(propose_args, "proposal", None)
        if rc:
            return rc
        held = [ipaddress.IPv4Network(c) for c in getattr(propose_args, "replaced", [])]
        own = {f: {str(n) for n in load_cidrs(site.dir / f)} for f in ("scope.deny", "scope.fragile")}
        extra = (*extra, *(line for it in cover_items for line in
                           _warning(it, own["scope.deny"], own["scope.fragile"])))
        wrote = _scope_bytes(site.dir) != before
    reasons = list(notes)                     # why a site acknowledged before is asked again
    try:
        ack = authorisation.load_acknowledgement(site)
    except authorisation.AuthorisationError as exc:
        if authorisation.previous_version(site) is None:
            raise                             # edited, unreadable, copied: a refusal, as in scan run
        ack = None                            # another engine's file: replaced whole by a new one
        reasons.append(str(exc))
    if ack is not None:
        reasons += [p for p in authorisation.check_ack(ack, site, network)
                    if p not in authorisation.ACK_OWN_REFUSALS]
    for reason in reasons:
        print(f"quickstart: asks again: {reason}")
    new = ipaddress.IPv4Network(network.cidr)
    if any(h.subnet_of(new) and h != new for h in held):   # QSPN-WIDEN-2: ONE screen, never a status
        was = [str(h) for h in held]
        extra = (*extra, f"  widened:   scope.allow held {', '.join(was)} and now holds all of {new}")
        if out is not None:
            out["widened"] = {"was": was, "now": str(new)}
    if wrote and args.i_am_authorised:
        reasons.append("this call changed the scope: confirm this screen again")
        print("quickstart: this call changed the scope: confirm this screen again")
    if out is not None:
        out["asked_again"] = list(reasons)
    rc = _acknowledge(site, network, None if wrote else args.i_am_authorised, label="quickstart",
                      again=_quickstart_line(args), scans=True, out=out, extra=extra)
    if rc:
        if out is not None and (out["screen"] or {}).get("token"):
            out["status"], out["again"] = "ask", _quickstart_line(args)
        return rc
    return _run_and_report(args, out, name)





def cmd_engagement_new(args) -> int:
    site = load_site(args.site)
    approved_on = date.fromisoformat(args.approved_on) if args.approved_on \
        else datetime.now().astimezone().date()
    # an approval has to name something to scan, an address range or a hostname; refused here, in
    # one line, rather than as two empty lists the engine would (rightly) refuse further down
    hosts, problems = hostscope.split_hosts(args.hosts or "")
    if problems:
        return _refused("engagement new: " + "; ".join(problems))
    if not (args.ranges or "").strip() and not hosts:
        return _refused("engagement new: at least one of --ranges or --hosts is required")
    # --from/--to reach engagement.new_engagement as written: it parses them and refuses a time
    # without a UTC offset rather than guessing the site's.
    ranges = args.ranges.split(",") if args.ranges else []
    # SPEED-2 + NETLIMIT-1: the approval always names its speed, from one optional question
    try:
        speed = approval_intensity(args.network_limit, _whole(args.limit_rps), _whole(args.limit_pps))
    except ValueError as exc:
        return _refused(f"engagement new: {exc}")
    f = engagement.new_engagement(site, args.id, args.approver_name, args.approver_role,
                                  args.approver_email, ranges, args.profiles.split(","),
                                  args.start, args.end, approved_on, intensity=speed, hosts=hosts,
                                  sector=args.sector,
                                  frameworks=[f.strip() for f in args.frameworks.split(",")]
                                  if args.frameworks else ())
    print(f)                                   # stdout stays the path alone
    print(f"approval speed: {speed_summary(speed)}", file=sys.stderr)
    return 0


def _whole(text: str | None):
    """A --limit-* value as an int when it is one, else the text (approval_intensity refuses it)."""
    if text is None:
        return None
    return int(text) if text.strip().isdecimal() else text


def cmd_engagement_check(args) -> int:
    site = load_site(args.site)
    eng = engagement.load_engagement(site, args.id)
    if args.range is None and args.host is None:
        return _refused("engagement check: at least one of --range or --host is required")
    problems = engagement.check(eng, site, args.range, args.profile,
                                now=datetime.now().astimezone(), host=args.host)
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("OK")
    return 0 if not problems else 2


def cmd_tools(args) -> int:
    """Probes each found tool (version + identity): run by a person, never by the console."""
    for name, info in tools.inventory(probe=True).items():
        status = ("MISSING" if not info.path else "BUSY" if info.rejected and info.timed_out
                  else "REJECTED" if info.rejected else "yes")
        # NEXT 393 r2: a busy row's rejection names no path (it is report text); the operator reading
        # this line gets the hand check that tells a busy machine from a hung binary
        hand = (f"; {tools.HAND_CHECK.format(check=tools.hand_check(name, info.path))}"
                if status == "BUSY" else "")
        print(f"{name:<10} {status:<8} {info.version or '':<8} "
              f"{'privileged' if info.privileged else '':<11} {info.path or ''}"
              + (f"  ({info.rejected}{hand})" if info.rejected else ""))
    return 0


# `scan stats` (spec §8d product loop `:483-485`): the per-rule counts a site's runs already wrote,
# read back as the export. The columns and their order are the table's own; the rule id and the
# severity read left, everything else is a count and reads right.
STATS_COLUMNS = ("rule", "severity", "fired", "accepted", "false_positive", "expired",
                 "fp_rate", "runs")
STATS_LEFT = ("rule", "severity")


def _stats_since(value: str | None):
    """`--since` as a date, or an error line for `_refused`: the cut is one calendar day, and a
    half-read filter would print a table of runs the operator never asked for rather than say it
    could not cut."""
    if value is None:
        return None, None
    try:
        return date.fromisoformat(value), None
    except ValueError:
        return None, f"--since {value!r} is not a date: YYYY-MM-DD"


def _stats_sites(args):
    """The sites to read: the ones named, or every site folder under the runs root when none was. A
    name is `NAME_RE` (`scanengine/site.py:23`) or the call is refused, because a typo is no table of
    zeroes, and a well-formed name is refused too when it is no site and never ran: neither
    `sites_dir()/<name>` (the site a `site.yml` describes) nor `runs_dir()/<name>` (the runs a deleted
    site left behind) exists, so the two places this command could read counts from both answer nothing
    and the name is what the operator typed wrong.

    No site folder is loaded, and neither folder has to be the *site*: these are a run's own artefacts,
    so a site whose folder is gone still gets its counts printed from the runs it left, and a site that
    exists and has never run gets the absence, not a refusal."""
    if not args.site:
        base = runs_dir()
        if not base.is_dir():
            return [], None
        return sorted(d.name for d in base.iterdir()
                      if d.is_dir() and NAME_RE.fullmatch(d.name)), None
    for name in args.site:
        if not NAME_RE.fullmatch(name):
            return None, (f"unknown site {name!r}: a site name is lower-case letters, digits "
                          f"and -, and it is a folder under {runs_dir()}")
        if not (sites_dir() / name).is_dir() and not (runs_dir() / name).is_dir():
            return None, (f"unknown site {name!r}: no folder under {sites_dir()} or {runs_dir()}")
    return list(dict.fromkeys(args.site)), None


def _stats_sort_key(row: dict):
    """The row a site argued with most first (`fp_rate` descending, then the rule id): a rule that
    never fired has no rate, and that row is last, not first by an accident of arithmetic."""
    rate = rulestats.fp_rate(row)
    return (-(rate if rate is not None else -1.0), str(row.get("rule") or ""))


def _stats_cells(row: dict) -> list[str]:
    """One aggregated row as the table's cells, in `STATS_COLUMNS`' order. A rule that never fired
    shows a dash where its rate would be, which is not the claim a printed 0.00 makes."""
    rate = rulestats.fp_rate(row)
    cells = {"rule": str(row.get("rule") or "-"), "severity": str(row.get("severity") or "-"),
             "fp_rate": "-" if rate is None else f"{rate:.2f}"}
    for column in ("fired", "accepted", "false_positive", "expired", "runs"):
        cells[column] = str(row.get(column, 0))
    return [cells[column] for column in STATS_COLUMNS]


def _stats_table(rows: list[dict]) -> list[str]:
    """The table: the header, then one row per rule, every column padded to the widest cell in it."""
    grid = [list(STATS_COLUMNS)] + [_stats_cells(row) for row in sorted(rows, key=_stats_sort_key)]
    widths = [max(len(cells[i]) for cells in grid) for i in range(len(STATS_COLUMNS))]
    return ["  ".join((cell.ljust if STATS_COLUMNS[i] in STATS_LEFT else cell.rjust)(widths[i])
                      for i, cell in enumerate(cells)).rstrip() for cells in grid]


def _stats_silences(meta: dict) -> list[str]:
    """The two silences, one line each, by run folder: an old run that wrote no `rule-stats.json` and
    a file nobody can parse are named, never added to a row as a zero (`rulestats.aggregate` keeps
    the three answers apart, and so does this table)."""
    lines = []
    if meta["no_stats"]:
        lines.append("runs with no rule-stats.json: " + " ".join(meta["no_stats"]))
    if meta["unreadable"]:
        lines.append("rule-stats.json this reader cannot parse: " + " ".join(meta["unreadable"]))
    return lines


def cmd_stats(args) -> int:
    """`scan stats` (spec §8d product loop `:483-485`): what each rule did across a site's runs, as
    counts and nothing else. It reads `runs/<site>/*/rule-stats.json` and writes nothing, so it takes
    no site lock — a purge that moves a run folder mid-read costs that run a line in the silence
    lists, which is the same answer the console would give for it, and never a wrong sum.

    A site with no statistics at all is an absence and says so, still exiting 0: a site whose runs all
    predate the artefact, or that has never run, is one `scan rebuild` away from the table, not a
    failure. A refusal is a cut that cannot be made (`--since`), a name that is not a site name, or a
    name that is no site and no run folder anywhere (`_stats_sites`): a table with one empty section
    reads as a site that scanned nothing, which is a claim about a site the operator may never have
    had."""
    since, error = _stats_since(args.since)
    if error:
        return _refused(error)
    names, error = _stats_sites(args)
    if error:
        return _refused(error)
    today = date.today()
    # one call for every site, because that is where the guard on the way out lives: `export_rows`
    # checks each row before it returns it, so a row this command prints has been checked, and the
    # check is not something a second reader of the same artefacts could forget
    # (`scanengine/rulestats.py`: `assert_no_hostnames`, spec §8d: counts only, never hostnames).
    per_site: dict[str, dict] = {}
    rulestats.export_rows([runs_dir() / name for name in names], today, since, per_site=per_site)
    sites, blocks = [], []
    for name in names:                              # one entry per site, in the order it was named
        got = per_site[name]
        sites.append({"site": name, "rules": got["rules"],
                      "unknown_trend": got["unknown_trend"], "no_stats": got["no_stats"],
                      "unreadable": got["unreadable"]})
        blocks.append((name, got["rules"], got))
    if args.json:
        print(json.dumps({"sites": sites}, indent=1))     # one object, so it parses whole
        return 0
    print(f"scan stats: counts as of {today}")
    for name, rows, meta in blocks:
        print(f"\nsite {name}")
        if rows:
            for line in _stats_table(rows):
                print(line)
            if meta["unknown_trend"]:
                print("unknown-role devices, oldest→newest: "
                      + " ".join(str(n) for n in meta["unknown_trend"]))
        else:
            print(f"no rule statistics yet for {name}; run scan rebuild on its runs")
        for note in _stats_silences(meta):
            print(note)
    return 0


# `scan doctor` (spec §8d step 2): every fact below reaches the host through the module that owns
# that part of it — the tools through `tools`, the descriptor through `environment`, the site folder
# and the verdicts through `doctor` — so the command reads, prints and refuses, and invents nothing
# of its own. The two timeouts are the doctor's own: a local argv gets the same cap a tool's version
# probe gets (`scanengine/tools.py:22-29`), and a probe of someone else's machine never waits long.
HOST_ARGV_TIMEOUT = 10
PROBE_TIMEOUT = 10


def _read_host_file(path: str) -> str:
    """One host file, as text. Anything that raises — absent, a directory, no permission — is that
    kind's silence (`scanengine/environment.py:126-132`), so a host missing a file still detects."""
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _run_host_argv(argv: list[str]) -> str:
    """One fixed local argv, no shell, and its stdout whatever its exit code:
    `systemd-detect-virt` prints `none` and exits 1 on a host it cannot place, which is an answer
    rather than a failure. Nothing in the argv table this reads reaches the network
    (`scanengine/environment.py:44-61`)."""
    return hostnet.host_text(subprocess.run(argv, capture_output=True, timeout=HOST_ARGV_TIMEOUT,
                                            check=False).stdout)


def _scan_link(iface: str | None) -> dict | None:
    """run.json's `scan_link` (GIVEUP-1): an annotation, so a host that will not answer gives None and
    never stops a run (the same doctrine as the environment detection)."""
    try:
        return environment.scan_link(iface, _host_probes())
    except Exception:
        return None


def _host_probes() -> environment.Probes:
    """The seam a detection asks this host through, built at call time so a test can plant a host of
    its own rather than read this machine's `/etc` (`tests/test_cli.py`: `host`)."""
    return environment.Probes(_read_host_file, _run_host_argv, os.environ)


def _kb_rows():
    """This host's KB meta rows, the doctor's own shape: `scanengine/vulns.py`: `kb_meta_rows`, which
    the console's launch gate calls too, so the two gates date one store. This name is the seam the
    tests plant their own KB behind (`tests/test_cli.py`: `fresh_kb`)."""
    return vulns.kb_meta_rows()


def _analyst_models(site: Site) -> list:
    """What the site's own model endpoint says it has (`GET <url>/models`): the second of the two
    questions `--probe` pays for, and UNVERIFIED, since the product's only other call to this
    endpoint is `POST <url>/chat/completions` (`scanengine/analyst_prompt.py:75`). A key, if this
    site has one, is read per call and sent as a header to the URL the site named, as the analyst's
    client does (`scanengine/analyst_prompt.py:62-66`); an HTTP answer is refused in the words that
    client gives one, which is what lets the doctor tell a route it does not support from an
    endpoint that is not there."""
    cfg = site.analyst
    headers = {}
    if cfg.api_key_file is not None:
        headers["Authorization"] = f"Bearer {cfg.api_key_file.read_text(encoding='utf-8').strip()}"
    try:
        request = urllib.request.Request(f"{cfg.url}/models", headers=headers)
        with urllib.request.urlopen(request, timeout=PROBE_TIMEOUT) as response:
            return json.loads(response.read()).get("data") or []
    except urllib.error.HTTPError as exc:
        raise ValueError(f"the model endpoint answered HTTP {exc.code}") from exc


def cmd_doctor(args) -> int:
    """`scan doctor` (spec §8d step 2): what this host cannot do and what this site's folder lacks,
    said before a run costs it twenty minutes. It writes only what a person tells it to write —
    `--detect` (this host, as a descriptor) and `--confirm` (a name on one kind of that descriptor) —
    and both go through `environment`, which owns the file. Neither writes into a run folder, so the
    command takes no site lock: `env.json` lives in the site folder, which is no purge's territory.

    Nothing outside this host is asked unless `--probe` says so (constraint 1): with no probe
    injected the doctor makes no SIEM check and no analyst check at all, so a site declaring a
    manager is neither asked about nor refused. A host that answered nothing yields a descriptor of
    gaps, and gaps stop nothing: the three descriptor problems annotate
    (`scanengine/doctor.py`: `_env_check`), which is what keeps a site that has just been detected —
    and so, of nothing yet confirmed — runnable."""
    site = load_site(args.site)                     # a bad site is one line and exit 2, as ever
    selected = engagement.load_profiles(CONFIG / "profiles.yml")[args.profile]["stages"]
    now = datetime.now().astimezone()
    descriptor = None
    # The host is read first, so a run of both flags vouches for what this detection just wrote
    # rather than for a descriptor it is about to overwrite.
    if args.detect:
        descriptor = environment.detect(site, _host_probes(), now=now)
        environment.write(site.dir, descriptor)
    if args.confirm:
        # E8: an explicit name wins, else this process's user. Neither is a confirmation nobody can
        # be traced to, which is no audit trail: refused, with the file on disk untouched.
        operator = args.operator or os.environ.get("USER")
        if not operator:
            return _refused("name the operator: --confirm KIND --operator NAME")
        descriptor = environment.confirm(site.dir, args.confirm, operator, now)
    d = descriptor if descriptor is not None else environment.load(site.dir)
    # The two probes are built lazily, inside the doctor's own try: building a connector is the
    # session's cost, and a site whose manager will not answer owes a gap line and not a crash.
    siem_agents = (lambda: siem.for_site(site).agents()) if args.probe else None
    analyst_probe = (lambda: _analyst_models(site)) if args.probe else None
    # Everything the doctor is asked to date or to call is handed over, never looked up beside it:
    # the inventory this run would use, the KB store the vulns step would read, this site's
    # descriptor, and this site's `exceptions.yml` problems — the lines the findings page prints, from
    # the same loader and the same rule ids (`scanengine/exceptions.py`: `problem_lines`), because the
    # template a new site is copied from tells the operator that this command prints one line per
    # unreadable item. A site with no such file gives no lines, which is that loader's own "nothing to
    # say". The vendor table is the one path read inside the doctor, by the module attribute
    # `scan update-oui` writes.
    checks = doctor.check_site(site, now=now, selected=selected,
                               tools_infos=tools.inventory(probe=True), kb_meta=_kb_rows(),
                               siem_agents=siem_agents, analyst_probe=analyst_probe, descriptor=d,
                               exceptions=site_exceptions.problem_lines(site.dir),
                               # this host's `ip -4` answers, asked only of a site holding an
                               # acknowledgement: its row is judged as a free run would be (D-24a)
                               host=scopeprop.read_host)
    blocked = doctor.blocking(checks)
    if args.json:
        # For a script or a future console reader (the console runs the doctor in-process,
        # app/web_scans.py): one object on stdout and nothing beside it, so it parses whole. The
        # gaps a run would carry are under constraint 7's name and never the analyst's bare `gaps`
        # (`scanengine/report.py`: `NOTE_KEYS`).
        print(json.dumps({"site": site.name, "detected_at": d.detected_at if d else None,
                          "descriptor": asdict(d) if d else None,
                          "checks": [asdict(c) for c in checks],
                          "pre_run_gaps": doctor.gap_lines(checks),
                          # NEXT 70 (b): what the CLI prints as `scan: note:` (a retired site.yml
                          # key), its own key: never a check and never in pre_run_gaps (the report)
                          "notices": list(site.notices)}, indent=1))
        return 1 if blocked else 0
    print(doctor.render(checks, site))
    for line in site.notices:
        print(f"scan: note: {line}", file=sys.stderr)
    print(f"descriptor: {site.dir / environment.ENV_FILE}")
    if not blocked:
        print("scan run is allowed for this site")
        return 0
    print(f"{len(blocked)} blocking gap(s): scan run refuses until they are fixed; "
          f"scan run --allow-gaps starts it anyway")
    return 1


def _user_agent() -> str:
    """The honest product name and version; never a browser's or curl's. No metadata, no version."""
    from importlib import metadata
    try:
        return f"scan-console/{metadata.version('scan-console')}"
    except metadata.PackageNotFoundError:
        return "scan-console"


def cmd_update_oui(args) -> int:
    """Download to a temp file beside the table, then install it through `oui.import_table`: the
    download passes exactly the checks `scan import-oui` does, and the old table survives any failure."""
    def fail(what: str) -> int:
        print(f"scan: update-oui failed: {what}; download oui.csv from {oui.OUI_URL} in a browser "
              f"and run `scan import-oui FILE`", file=sys.stderr)
        return 1
    req = urllib.request.Request(oui.OUI_URL, headers={"User-Agent": _user_agent()})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        return fail(f"HTTP {e.code}")
    except http.client.HTTPException as e:
        return fail(f"download interrupted ({type(e).__name__})")
    except OSError as e:           # URLError, timeouts, resets
        return fail(f"network error ({e})")
    tmp = None
    try:
        oui.DEFAULT_OUI.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=oui.DEFAULT_OUI.parent, prefix=".oui-dl-", suffix=".tmp")
        tmp = Path(name)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        n = oui.import_table(tmp)
    except oui.OuiImportError as e:
        print(f"scan: update-oui: the download was refused: {e}; or run `scan import-oui FILE`",
              file=sys.stderr)
        return 1
    except OSError as e:
        print(f"scan: update-oui: cannot write the table under {oui.DEFAULT_OUI.parent}: "
              f"{e.strerror or e}", file=sys.stderr)
        return 1
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    print(f"{n} vendors -> {oui.DEFAULT_OUI}")
    return 0


def cmd_import_oui(args) -> int:
    try:
        n = oui.import_table(Path(args.file))
    except oui.OuiImportError as e:
        print(f"scan: import-oui: {e}", file=sys.stderr)
        return 1
    print(f"{n} vendors -> {oui.DEFAULT_OUI}")
    return 0


def _class_age(name: str, days: int | None) -> str:
    """One class in the dry run's header: the age it is kept for, or `keep` — this site's policy gives
    that class no age at all, which is how records are kept unless the site says otherwise (D3)."""
    return f"{name}>{days}d" if days is not None else f"{name}=keep"


def _policy_line(site: Site, policy: Retention, trash: bool) -> str:
    """The dry run's header: this site, and the policy its plan was built under exactly as loaded.
    `trash` is the effective answer — the site's own unless the flag overrode it — because the line
    tells the operator what an apply would do with the bytes, not what site.yml happens to say. A
    `trash_days` of None is a site's own `trash_days: null`: the trash never drains, which reads
    `trash=on(never expires)` and not `trash=on(Noned)`."""
    cap = "(never expires)" if policy.trash_days is None else f"({policy.trash_days}d)"
    trash_token = f"trash={'on' if trash else 'off'}" + (cap if trash else "")
    return (f"purge: site {site.name} · policy "
            + " ".join([_class_age("raw", policy.raw_days),
                        _class_age("derived", policy.derived_days),
                        _class_age("record", policy.record_days),
                        f"keep_last={policy.keep_last}", trash_token,
                        f"audit_max={policy.audit_max_bytes // (1024 * 1024)}MiB"]))


def _floor_warning(site: Site, policy: Retention) -> str | None:
    """One line, naming the floor and this site's own number, when it keeps raw or derived under six
    months (Task 1): a warning at dry-run time and never a load error, because compliance scope is
    still open. A class this site never purges is under no floor — it is kept, not kept briefly."""
    under = [f"{name} {days}d" for name, days in (("raw", policy.raw_days),
                                                  ("derived", policy.derived_days))
             if days is not None and days < COMPLIANCE_FLOOR_DAYS]
    if not under:
        return None
    return (f"scan: warning: site {site.name} keeps {', '.join(under)}, under the "
            f"{COMPLIANCE_FLOOR_DAYS}d compliance floor")


def _purge_filters(args):
    """The plan's filter triple, checked before the site is locked, because a bad one is a refusal and
    a refusal should not have to wait for a lock: `--older-than` is a whole number in the plan's own
    unit (`90d`, and nothing else reads as an age), `--class` is one of the three classes a policy can
    age out, `--run` is a run id of the shape the engine writes (`scanengine/run.py:13`). That such a
    folder exists and has a readable `run.json` is `build_plan`'s to answer, and it answers with a
    refusal too. Returns the filters, or an error line for `_refused`."""
    if args.klass is not None and args.klass not in PURGE_CLASSES:
        return None, f"unknown --class {args.klass!r}; choose from {', '.join(PURGE_CLASSES)}"
    older_than = None
    if args.older_than is not None:
        got = OLDER_THAN_RE.fullmatch(args.older_than)
        if not got:
            return None, (f"--older-than {args.older_than!r} is not an age: a whole number and a d, "
                          f"like 90d")
        older_than = int(got["days"])
    if args.run is not None and not RUN_ID_RE.fullmatch(args.run):
        return None, (f"--run {args.run!r} is not a run id: 20261112_145000, "
                      f"or 20261112_145000-2 for a second run in the same second")
    return {"older_than_days": older_than, "class": args.klass, "run": args.run}, None


def _print_plan(plan: purge.Plan) -> None:
    """The plan as the dry run shows it: one line per file it would take — the run it belongs to, its
    site-relative path, class, age, size and the rule that selected it, so a person can check the rule
    against the age rather than trust the set. Then one line per thing it refused, a whole protected
    run being one line and not one per file of it (its engine log goes with it); then every file this
    plan knows no class for, which the operator is owed as much as the deletions (D2); then the
    totals. The paths are printed as the plan names them, which is how an apply looks them up."""
    for e in plan.entries:
        print(f"{e.run_id or '-'}  {e.site_rel}  {e.cls}  {e.age_days}  {e.size_bytes}  {e.rule}")
    for k in plan.kept:
        print(f"kept: {k.site_rel}  {k.cls}  {k.reason}")
    if plan.unclassified:
        print(UNCLASSIFIED_HEADING)
        for rel in plan.unclassified:
            print(rel)
    held = sum(1 for k in plan.kept if k.cls == purge.RUN_CLASS)
    print(f"totals: {len(plan.entries)} files, {sum(e.size_bytes for e in plan.entries)} bytes, "
          f"{held} runs protected, {len(plan.unclassified)} unclassified")


def _stored_plan_hash(f: Path) -> str | None:
    """The hash the last dry run left in the plan file: the promise an apply holds itself to. None
    when that file promises nothing readable — absent, half-written, hand-edited — because an
    apply may not spend a plan it cannot read (roadmap §5 :141-142)."""
    try:
        got = json.loads(f.read_text(encoding="utf-8"))["plan_hash"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return got if isinstance(got, str) else None


def cmd_purge(args) -> int:
    site = load_site(args.site)                     # a bad site is a message and exit 2
    filters, error = _purge_filters(args)           # a bad filter is one, before the site is locked
    if error:
        return _refused(error)
    site_dir = runs_dir() / site.name               # where this site's runs and its audit log live
    planned = site_dir / purge.PLAN_FILE    # what a dry run leaves and an apply spends
    # An apply is only ever the dry run's own delete, so the promise is asked for before the tree
    # is opened: a site nobody has dry-runned is refused without one file being read or hashed.
    stored = _stored_plan_hash(planned) if args.apply else None
    if args.apply and stored is None:
        return _refused(f"{planned}: no plan to apply; run the dry run first")
    # The site, locked exclusive, before one byte of it is opened, read or hashed (D6): a dry run that
    # planned against a live engine would promise files that are still being written, and an apply
    # would move them out from under it. Never waits, so a busy site is one refusal line.
    try:
        lock = acquire(site_dir, shared=False, block=False)
    except LockHeld as held:
        return _refused(str(held))
    try:
        policy = site.retention                     # the plan hash covers these numbers, as loaded
        trash = policy.trash if args.trash is None else args.trash    # the flag, else D3's default
        now = datetime.now().astimezone()
        try:
            plan = purge.build_plan(site, site_dir, policy=policy, filters=filters, now=now)
        except ValueError as exc:         # a --run whose run.json cannot be read (purge.py:540-541)
            return _refused(str(exc))
        if stored is not None and stored != plan.plan_hash:
            # the tree, the policy or the filters moved since that plan was printed, so the set on
            # disk is not the set this run would delete: refused, naming both hashes, deleting
            # nothing and keeping the plan for the next dry run to overwrite.
            return _refused(f"plan changed (stored {stored} ≠ current {plan.plan_hash}); "
                            f"run the dry run again")
        print(_policy_line(site, policy, trash))
        warning = _floor_warning(site, policy)
        if warning:
            print(warning, file=sys.stderr)
        _print_plan(plan)
        if not args.apply:
            print(f"plan: {purge.write_plan(site_dir, plan)}")
            return 0                            # the tree was only read; one plan file was written
        summary = purge_delete.apply(site_dir, plan, policy=policy, now=now,
                                     operator=args.operator, trash=trash)
        # The plan file goes last, once apply has written its summary line: a plan is spent by
        # the apply that carried it out, so the next apply needs a dry run of its own.
        planned.unlink(missing_ok=True)
        print(f"applied: {summary.files} files, {summary.bytes} bytes, {summary.kept} kept, "
              f"{summary.failed} failed  (plan {summary.plan_hash})")
        return 1 if summary.failed else 0
    finally:
        lock.release()


def _kb_store(args):
    """--store, or the KB the vulns step reads (SCAN_VULNKB, else the default path)."""
    args.store = args.store or str(vulns.kb_path())
    return args


class _StrictParser(argparse.ArgumentParser):
    """No abbreviated long flags (NEXT 97): `--new` must never quietly mean `--new-site`. Subparsers are made
    by the parent's class, so every `add_parser` below is strict too (the parent's setting does not carry over
    by itself; the class does)."""

    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)


def build_parser() -> argparse.ArgumentParser:
    """The one parser every `scan` argv goes through; `scan quickstart` builds the argv of the
    commands it chains with it too, so each gets exactly the defaults a typed command gets."""
    p = _StrictParser(prog="scan", description="Deterministic, scope-guarded network scan engine")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--site", required=True)
    # absent = a free run (D-24a): authorised by the site's acknowledgement of this machine's network
    r.add_argument("--engagement")
    # a run aims at addresses, at names, or at both, so neither of these two is required and
    # cmd_run refuses a run that names neither
    r.add_argument("--range")                          # the CIDR to scan
    r.add_argument("--target", action="append", dest="target_names", default=[],
                   metavar="NAME", help="a hostname to scan; repeatable, or several in one flag")
    r.add_argument("--profile", choices=("quick", "standard", "full"), default="quick")
    r.add_argument("--stages", metavar="a,b",
                   help="comma-separated stages to run; must be a subset of --profile's stages "
                        "(config/profiles.yml), default all of them")
    r.add_argument("--no-baseline", action="store_true")
    r.add_argument("--no-analyst", action="store_true")   # no model call: the report has no notes
    r.add_argument("--full-web", action="store_true")     # nuclei on every web service, none carried
    r.add_argument("--allow-gaps", action="store_true")   # start past a blocking doctor gap
    # start although a run's stop was not confirmed (NEXT 190 b): recorded in pre_run_gaps; --allow-gaps never implies it
    r.add_argument("--despite-unconfirmed-stop", action="store_true")
    r.add_argument("--run-id")                      # the console names the run (20261112_145000)
    # NEXT 343 T9: lowers the run's fragile mode (never raises it above the site or the engagement); hidden until T11
    r.add_argument("--fragile", choices=FRAGILE_MODES, default=None, help=argparse.SUPPRESS)
    r.set_defaults(func=cmd_run)
    # a client's first site (M7, spec §8d step 1); the siem type is refused by onboarding rather
    # than by argparse's own 2, as `purge --class` is, so one line says why
    s = sub.add_parser("site")
    ssub = s.add_subparsers(dest="site_cmd", required=True)
    sn = ssub.add_parser("new")
    sn.add_argument("name")                              # the folder, and site.yml's `name:`
    # each has a default (Z0.4): the name, this host's timezone, ~/nuclei-templates, no SIEM
    sn.add_argument("--display-name")
    sn.add_argument("--timezone")                        # checked against this host's zoneinfo
    sn.add_argument("--nuclei-templates")
    sn.add_argument("--siem")                            # none | wazuh
    sn.add_argument("--siem-host")                       # with --credential-file, for a wazuh site
    sn.add_argument("--credential-file")
    sn.add_argument("--report-org")                      # each defaults to --display-name
    sn.add_argument("--report-footer")
    sn.set_defaults(func=cmd_site_new)
    sa = ssub.add_parser("authorise")
    sa.add_argument("--site", required=True)
    sa.add_argument("--i-am-authorised", dest="i_am_authorised", metavar="TOKEN")
    sa.set_defaults(func=cmd_site_authorise)
    # Z0.1: this machine's network as a site's scope, shown, then written only on --write
    sc = sub.add_parser("scope")
    scsub = sc.add_subparsers(dest="scope_cmd", required=True)
    sp = scsub.add_parser("propose")
    sp.add_argument("--site", required=True)
    sp.add_argument("--remove", action="append", default=[], metavar="CIDR",
                    help="drop a proposed network; repeatable (nobody types a range)")
    sp.add_argument("--write", action="store_true")       # make it the site's scope.allow
    sp.add_argument("--replace", action="store_true")     # over a scope.allow edited by hand
    sp.add_argument("--json", action="store_true")        # one object, for the console
    sp.set_defaults(func=cmd_scope_propose)
    # Z0.4: one command from a fresh machine to a report, through the commands above and `run`
    q = sub.add_parser("quickstart")
    q.add_argument("--site", default=None)            # None = not given: QUICKSTART_SITE without the flag
    q.add_argument("--site-per-network", dest="site_per_network", action="store_true")   # QSPN
    q.add_argument("--use-site", dest="use_site", metavar="NAME")    # only with the flag (QSPN-LIST-25N)
    q.add_argument("--new-site", dest="new_site", action="store_true")
    q.add_argument("--profile", choices=("quick", "standard", "full"), default=QUICKSTART_PROFILE)
    q.add_argument("--remove", action="append", default=[], metavar="CIDR",
                   help="drop a proposed network; repeatable (nobody types a range)")
    q.add_argument("--i-am-authorised", dest="i_am_authorised", metavar="TOKEN")
    q.add_argument("--run-id", metavar="ID")          # the console picks it, as for scan run
    q.add_argument("--json", action="store_true")     # one object on stdout at exit (UX1 / P3)
    q.set_defaults(func=cmd_quickstart)
    e = sub.add_parser("engagement")
    esub = e.add_subparsers(dest="engagement_cmd", required=True)
    n = esub.add_parser("new")
    n.add_argument("--site", required=True)
    n.add_argument("--id", required=True)
    n.add_argument("--approver-name", required=True)
    n.add_argument("--approver-role", required=True)
    n.add_argument("--approver-email", required=True)
    # an approval has to name something to scan: a range, a hostname, or both, so neither of these
    # two is required and cmd_engagement_new refuses an approval that carries neither
    n.add_argument("--ranges")                         # CIDRs it covers, comma-separated
    n.add_argument("--hosts")                          # hostnames it covers, comma-separated
    n.add_argument("--profiles", required=True)        # profiles it covers, comma-separated
    n.add_argument("--from", dest="start", required=True)
    n.add_argument("--to", dest="end", required=True)
    n.add_argument("--approved-on")                     # defaults to today
    n.add_argument("--sector")                          # D-12: the client's sector, free text
    n.add_argument("--frameworks")                      # D-12: compliance frameworks, comma-separated
    # NETLIMIT-1: the one speed question a client is asked; numbers only if its IT team gives any
    n.add_argument("--network-limit", action="store_true")   # traffic limit or sensitive equipment
    n.add_argument("--limit-rps")                       # with --network-limit: web requests/s
    n.add_argument("--limit-pps")                       # with --network-limit: port-scan packets/s
    n.set_defaults(func=cmd_engagement_new)
    c = esub.add_parser("check")
    c.add_argument("--site", required=True)
    c.add_argument("--id", required=True)
    c.add_argument("--range")                     # the address to check; one of this, --host
    c.add_argument("--host")                      # ... or the hostname, checked instead of a range
    c.add_argument("--profile", choices=("quick", "standard", "full"), required=True)
    c.set_defaults(func=cmd_engagement_check)
    # the host and the site folder, read before a run costs it twenty minutes (spec §8d steps 2 and
    # 2a). `--probe` is the only way this command asks another machine anything (constraint 1) and
    # `--confirm` the only way it signs a fact with a name (E8).
    d = sub.add_parser("doctor")
    d.add_argument("--site", required=True)
    d.add_argument("--detect", action="store_true")     # read this host into sites/<site>/env.json
    d.add_argument("--probe", action="store_true")      # the two checks that leave this host
    d.add_argument("--confirm")                         # one descriptor kind, vouched for
    d.add_argument("--operator")                        # whose name that confirmation carries
    d.add_argument("--json", action="store_true")       # one object, for the console
    # the profile decides which stages' tools may stop a run; `standard` is the one the run page and
    # the New-scan page offer, so it is the one the doctor assumes
    d.add_argument("--profile", choices=("quick", "standard", "full"), default="standard")
    d.set_defaults(func=cmd_doctor)
    b = sub.add_parser("rebuild")
    b.add_argument("run_dir")
    b.add_argument("--site")                            # for an M1 run, or to repeat a recorded site
    b.set_defaults(func=cmd_rebuild)
    r = sub.add_parser("report")
    r.add_argument("run_dir")
    r.add_argument("--site")                            # only for an M1 run that recorded none
    r.set_defaults(func=cmd_report)
    v = sub.add_parser("validate")                      # ACC1: score a run against a ground-truth file
    v.add_argument("run_dir", nargs="?")
    v.add_argument("--truth", required=True)
    v.add_argument("--site")                            # with --all: every run of this site, into one index
    v.add_argument("--all", action="store_true")
    v.set_defaults(func=cmd_validate)
    a = sub.add_parser("analyst")
    a.add_argument("run_dir")
    a.add_argument("--site")
    a.set_defaults(func=cmd_analyst)
    # every checked CVE with its verdict, as CSV: the run folder is only read
    x = sub.add_parser("export-cves")
    x.add_argument("run_dir")
    x.add_argument("--out")                                 # the default is stdout
    x.set_defaults(func=cmd_export_cves)
    i = sub.add_parser("import-harness")
    i.add_argument("harness_run")
    i.add_argument("--site", required=True)
    i.add_argument("--range", required=True)
    i.add_argument("--scanner-ip", required=True)
    i.add_argument("--started", required=True)
    i.add_argument("--oui")
    i.set_defaults(func=cmd_import)
    # the corpus (eval/corpus/): every case run offline, in this process, against the committed
    # answer. No site, no range, no engagement, so nothing to get wrong about a target.
    ev = sub.add_parser("eval")
    ev.add_argument("case", nargs="*")                 # case names; the default is every case
    ev.add_argument("--root")                          # default: SCAN_EVAL_CORPUS, else eval/corpus
    ev.add_argument("--freeze", action="store_true")   # rewrite expected.json with what the run got
    ev.set_defaults(func=cmd_eval)
    sub.add_parser("tools").set_defaults(func=cmd_tools)
    sub.add_parser("update-oui").set_defaults(func=cmd_update_oui)
    io_ = sub.add_parser("import-oui", help="install an IEEE oui.csv fetched by hand")
    io_.add_argument("file")
    io_.set_defaults(func=cmd_import_oui)
    # the product loop's own number (spec §8d product loop `:483-485`): a site's rules as counts,
    # summed over its runs, with nothing but counts in it. No site folder is loaded, so a site whose
    # folder is gone still gets its runs counted.
    t = sub.add_parser("stats")
    t.add_argument("--site", action="append")         # repeatable; the default is every site folder
    t.add_argument("--since")                         # YYYY-MM-DD, cut on a run's own id
    t.add_argument("--json", action="store_true")     # one object, for a script or the console
    t.set_defaults(func=cmd_stats)
    # run-data retention (M7b): no `--dry-run`, because the absence of `--apply` is the dry run and a
    # flag that can only be turned on to get the default is a way to lie (roadmap §5 :139 sketches one)
    g = sub.add_parser("purge")
    g.add_argument("--site", required=True)
    g.add_argument("--apply", action="store_true")     # without it nothing is deleted
    g.add_argument("--older-than")                     # 90d: a floor on top of the class's own age
    g.add_argument("--class", dest="klass")            # one class only; checked, argparse's 2 is not it
    g.add_argument("--run")                            # one run folder, and the engine log that is its
    g.add_argument("--trash", action=argparse.BooleanOptionalAction, default=None,
                   help="move purged files to the site's trash first (default: site.yml "
                        "retention.trash)")
    g.add_argument("--operator")                       # whose name every audit line carries
    g.set_defaults(func=cmd_purge)
    # the local vulnerability KB (scanengine.vulnkb): update-kb is the only one that downloads,
    # and only with --download AND the confirm flag; the default store is the one the vulns step reads
    from scanengine.vulnkb import __main__ as kb
    store_help = (f"store path (default: ${vulns.KB_ENV}, else "
                  "~/.local/share/scan-console/vulnkb.sqlite)")
    kb.add_update_args(sub.add_parser("update-kb", help="refresh the local vulnerability KB from "
                                      "publisher feeds (downloads; gated)"), store_help)
    kb.add_export_args(sub.add_parser("export-kb", help="write an offline KB bundle"), store_help)
    kb.add_import_args(sub.add_parser("import-kb", help="install an offline KB bundle"), store_help)
    sub.choices["update-kb"].set_defaults(func=lambda a: kb.run_update(_kb_store(a)))
    sub.choices["export-kb"].set_defaults(func=lambda a: kb.run_bundle("export", _kb_store(a)))
    sub.choices["import-kb"].set_defaults(func=lambda a: kb.run_bundle("import", _kb_store(a)))
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:        # bad site, scope line or engagement, unreadable
        print(f"scan: {exc}", file=sys.stderr)  # run folder, failed download: a message and exit 2,
        return 2                               # never a traceback


if __name__ == "__main__":
    sys.exit(main())
