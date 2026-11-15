"""scan: command line for the engine.

  scan run --site S --engagement ID --range CIDR --profile quick|standard|full
           [--stages a,b] [--no-baseline] [--no-analyst] [--full-web] [--run-id ID]
                                      after the scan, `analyse`, then `analyst` (only for a site
                                      with an analyst block; --no-analyst skips it) and `report`.
                                      A repeat run skips nuclei on web services unchanged since
                                      the previous same-profile run (at most 7 days) and carries
                                      their findings, marked; --full-web scans every service.
  scan engagement new --site S --id ID --approver-name N --approver-role R --approver-email E
                      --ranges A,B --profiles quick,standard --from ISO --to ISO
                      [--approved-on YYYY-MM-DD]
  scan engagement check --site S --id ID --range CIDR --profile P
  scan rebuild RUN_DIR [--site S]     re-derive versions.json from versions.xml and re-run
                                      inventory/rules/diff on existing raw files, in the site
                                      run.json records (--site only for an M1 run, or the same)
  scan report RUN_DIR [--site S]      write report.html and report.pdf into the run folder
  scan analyst RUN_DIR [--site S]     AI notes (advisory) beside the run: analyst.md/json
  scan import-harness DIR --site S --range CIDR --scanner-ip IP --started ISO [--oui CSV]
  scan tools                          which tools are installed / privileged
  scan update-oui                     download the IEEE OUI registry
  scan purge --site S [--apply] [--older-than 90d] [--class raw|derived|record] [--run ID]
             [--trash | --no-trash] [--operator NAME]
                                      what this site's retention policy would take: one line per
                                      file, the rule that selected it, then the totals; a dry run
                                      unless --apply, which deletes exactly the plan the last dry
                                      run printed and spends it

A run needs a site and a written engagement (spec §8b): every refusal below is one stderr line
and exit 2, before any run folder exists. Runs live in runs/<site>/<run id>/, audit in
runs/<site>/audit.jsonl — or under SCAN_RUNS_DIR, which is how the console points the engine at
the same tree it reads (see runs_dir()). --run-id lets the console pick the id (spec §7 "M2
decisions") so it can watch that folder from the moment it starts the child; every run folder also
carries engine.pid, the pid a caller uses to stop an engine that will not die on its own. Nothing
here ever deletes any of it, at any age: only `scan purge` does, and only when a person runs it.

Every command that writes into a run folder — `run`, `rebuild`, `report`, `analyst`,
`import-harness` — first takes that site's shared lock (scanengine/sitelock.py), so a `scan purge`
moving its bytes away is refused like any other refusal, before a file is written; two of these
commands still overlap each other, since a shared lock excludes only a purge.

Exit codes: 0 the run finished, 1 a stage failed or the run stopped, 2 the request was refused.
`scan purge` answers the same three: 0 the plan was printed, or applied with every planned file gone,
1 a file could not be moved or unlinked, 2 an unknown site, a busy site, a bad filter, no plan file
to apply, or a stored plan that no longer matches this tree under this policy (both hashes named,
nothing deleted, the plan kept for the next dry run).
"""
import argparse
import json
import os
import re
import shutil
import signal
import sys
import threading
import urllib.request
from datetime import date, datetime
from pathlib import Path

import yaml

from scanengine import (analyst, baseline, engagement, inventory, oui, purge, purge_delete,
                        report, siem, tools, vulns)
from scanengine.analyse import NO_VENDOR_TABLE, analyse
from scanengine.grammar import Ctx
from scanengine.guard import Guard
from scanengine.intensity import resolve_intensity, tls_parallel_source
from scanengine.inventory import agent_active
from scanengine.pipeline import POST_STAGES, STAGE_ORDER, run_pipeline
from scanengine.run import (RUN_ID_RE, RunState, StageState, local_ips, new_run_dir, now_iso,
                            scanner_ip_for)
from scanengine.site import Retention, Site, SiteError, load_site, scope_sha256
from scanengine.sitelock import LockHeld, acquire
from scanengine.stages import StageContext, discover, ports, versions

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config"           # product defaults: rules.yml and profiles.yml only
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
    silent = sum(1 for d in devices if d["wazuh"] and not agent_active(d))
    coverage = (" · SIEM agents not checked" if any(not d.get("wazuh_checked", True) for d in devices)
                else f" · with active SIEM agent {len(agented)} devices"
                     f" / {sum(len(d['ips']) for d in agented)} addresses"
                     + (f" · agent installed, not reporting {silent}" if silent else ""))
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


def exit_code(state: RunState) -> int:
    """A stopped run, or one with any failed stage, is a failure for the caller."""
    if state.state == "stopped" or any(s.state == "failed" for s in state.stages.values()):
        return 1
    return 0


def _refused(line: str) -> int:
    print(line, file=sys.stderr)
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


def cmd_run(args) -> int:
    site = load_site(args.site)                     # a bad site is a message and exit 2
    profiles = yaml.safe_load((CONFIG / "profiles.yml").read_text())
    profile = profiles[args.profile]
    selected = args.stages.split(",") if args.stages else profile["stages"]
    unknown = sorted(set(selected) - set(STAGE_ORDER))
    if unknown:
        return _refused(f"unknown stage {unknown[0]!r}; choose from {', '.join(STAGE_ORDER)}")
    if args.run_id is not None and not RUN_ID_RE.match(args.run_id):
        return _refused(f"run id {args.run_id!r} is not a run id: 20261112_145000, "
                        f"or 20261112_145000-2 for a second run in the same second")
    scope = site.scope()
    mine = local_ips()
    try:
        targets = scope.hosts(args.range, exclude=mine)
    except ValueError as exc:
        return _refused(str(exc))
    if not targets:
        return _refused("no in-scope addresses in that range")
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
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 2
    # the approval narrows the scope from here on: the guard and the stages see the engagement's
    # ranges only, so a host inside scope.allow but never approved can no longer be scanned.
    scope = scope.narrowed(eng.ranges)
    window = baseline.path(site.baseline_file)
    if site.baseline_file is not None and not args.no_baseline and \
            (not window.parent.is_dir() or not os.access(window.parent, os.W_OK)):
        # a scan without its baseline window looks like an incident, so refuse before starting
        return _refused(f"baseline file {window} is not writable; fix it or pass --no-baseline")
    infos = tools.inventory(probe=True)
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
            run_dir.mkdir(parents=True)                 # a racing same-id start raises and exits 2
        (run_dir / "engine.pid").write_text(f"{os.getpid()}\n")   # how a caller stops this engine
        state = RunState(id=run_dir.name, range=args.range, profile=args.profile, started=now_iso(),
                         scanner_ip=scanner_ip_for(targets[0]), privileged=infos["nmap"].privileged,
                         stages={s: StageState() for s in STAGE_ORDER if s in selected}
                         | {s: StageState() for s in ("vulns", "analyse", *POST_STAGES)},
                         site=site.name, engagement=eng.id, scope_sha256=scope_hash,
                         engagement_checksum=approval_hash,
                         ranges=list(eng.ranges),
                         full_web=args.full_web,
                         # what built this run, for the report: found tools only, version included;
                         # a found binary that failed its identity check says so (its stage skips)
                         tools={i.name: {"path": i.path, "version": i.version,
                                         "privileged": i.privileged}
                                        | ({"rejected": i.rejected} if i.rejected else {})
                                for i in infos.values() if i.path})
        state.save(run_dir)
        resolved, notes = resolve_intensity(site.intensity, eng.intensity)
        for note in notes:
            print(f"scan: warning: {note}", file=sys.stderr)
        guard = Guard(Ctx(scope, run_dir, site.nuclei_templates), site_runs / "audit.jsonl",
                      tools.paths(infos),
                      audit_extra={"site": site.name, "engagement": eng.id,
                                   "engagement_checksum": approval_hash,
                                   "scope_sha256": scope_hash},
                      intensity=resolved, not_after=eng.end)
        ctx = StageContext(run_dir=run_dir, target_range=args.range, scope=scope, guard=guard,
                           profile=profile, local_ips=mine, read_neigh=discover.read_neigh,
                           read_addrs=discover.read_addrs,
                           started=state.started, scanner_ip=state.scanner_ip, config_dir=CONFIG,
                           siem=siem.for_site(site) if "wazuh" in selected else None,
                           site_rules=site.rules_file(), tools=infos,
                           site=site, analyst=not args.no_analyst, intensity=resolved,
                           tls_parallel_source=tls_parallel_source(site.intensity, eng.intensity),
                           templates_dir=site.nuclei_templates,
                           profile_name=args.profile, full_web=args.full_web,
                           scope_sha256=state.scope_sha256)
        if not args.no_baseline:
            notes = [baseline.SMB_ANON_NOTE] if "smb" in selected else None
            baseline.append_start(state.id, state.scanner_ip, args.range, args.profile,
                                  _site_clock(state.started, site),
                                  tz_label=site.tz_label(now), site=site.name,
                                  path=site.baseline_file, notes=notes)
        install_stop_handler(guard)
        state = run_pipeline(state, ctx, _oui_table())
        if not args.no_baseline:
            baseline.mark_end(state.id, _site_clock(state.finished, site), path=site.baseline_file)
    finally:
        lock.release()                              # a killed engine drops it with its fd
    for name, s in state.stages.items():
        print(f"{name:<9} {s.state:<8} {s.reason or ''} {s.counts or ''}")
    print(summary(run_dir))
    return exit_code(state)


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
        table = _oui_table()
        if (run_dir / "versions.xml").exists():
            # re-derive versions.json from the raw nmap XML with the current parser, so a run recorded
            # before a versions.json key existed (cpes, version) is analysed and reported as a current
            # one would be; an unreadable versions.xml leaves the versions.json that is there
            try:
                versions.derive(run_dir)
            except Exception as exc:                      # noqa: BLE001 - half-written tool output
                print(f"scan: warning: versions.xml not re-derived ({exc}); kept versions.json",
                      file=sys.stderr)
        # [SECURITY REVIEW] judged as the live run was: the site scope narrowed by the ranges the run
        # recorded (cmd_run narrows by the engagement's); a run that recorded none gets the site scope
        scope = site.scope().narrowed(state.ranges) if state.ranges else site.scope()
        _vulns_step(run_dir, scope, table)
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
    half-written artefacts, which is a failed rebuild rather than a refusal to start one."""
    try:
        analyse(run_dir, CONFIG, scope, table, target_range, profile,
                site_rules=site.rules_file(), coverage=site.coverage,
                scope_sha256=scope_sha256(site.dir))
    except Exception as exc:                            # noqa: BLE001 - a torn artefact of the run
        print(f"scan: analysis failed ({type(exc).__name__}: {exc})", file=sys.stderr)
        return False
    return True


def _vulns_step(run_dir: Path, scope, oui_table: dict) -> None:
    """rebuild / import: the pipeline's vulns step, recorded in run.json just before analyse."""
    started = now_iso()
    res = vulns.run_vulns(run_dir, inventory.build(run_dir, oui_table, scope))
    state = RunState.load(run_dir)
    stage = StageState(state=res.state, reason=res.reason, started=started, finished=now_iso(),
                       counts=res.counts)
    later = ("analyse", *POST_STAGES)
    state.stages = ({k: v for k, v in state.stages.items() if k != "vulns" and k not in later}
                    | {"vulns": stage}
                    | {k: v for k, v in state.stages.items() if k in later})
    state.save(run_dir)
    print(f"vulns     {res.state:<8} {res.reason or ''} {res.counts or ''}")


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
            html_path, pdf_path = report.generate(run_dir, load_site(name),
                                                  datetime.now().astimezone())
        except report.ReportError as exc:
            return _refused(str(exc))
        print(html_path)
        print(pdf_path)
        return 0
    finally:
        lock.release()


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
        hosts = [{"ip": h["ip"], "mac": h.get("mac", ""), "seen_by": h.get("seen_by", "")}
                 for h in json.loads((src / "hosts.json").read_text())]
        (run_dir / "hosts.json").write_text(json.dumps(hosts, indent=1))
        if (run_dir / "ports.xml").exists():
            ports.derive(run_dir)
        if (run_dir / "versions.xml").exists():
            versions.derive(run_dir)
        # `imported`, never `done`: this run called no scanner of its own, so it can never claim
        # a scan happened (audit item 9). The one stage record it gets is the vulns step below,
        # which did run.
        RunState(id=run_dir.name, range=args.range, profile="imported", started=args.started,
                 scanner_ip=args.scanner_ip, privileged=False, stages={}, state="imported",
                 finished=args.started, site=site.name).save(run_dir)
        table = _oui_table(Path(args.oui) if args.oui else None)
        _vulns_step(run_dir, site.scope(), table)
        done = _analyse(run_dir, site, site.scope(), table, args.range, "imported")
        if done:
            print(summary(run_dir))
        return 0 if done else 1
    finally:
        lock.release()


def cmd_engagement_new(args) -> int:
    site = load_site(args.site)
    approved_on = date.fromisoformat(args.approved_on) if args.approved_on \
        else datetime.now().astimezone().date()
    # --from/--to reach engagement.new_engagement as written: it parses them and refuses a time
    # without a UTC offset rather than guessing the site's.
    f = engagement.new_engagement(site, args.id, args.approver_name, args.approver_role,
                                  args.approver_email, args.ranges.split(","),
                                  args.profiles.split(","), args.start, args.end, approved_on)
    print(f)
    return 0


def cmd_engagement_check(args) -> int:
    site = load_site(args.site)
    eng = engagement.load_engagement(site, args.id)
    problems = engagement.check(eng, site, args.range, args.profile,
                                now=datetime.now().astimezone())
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("OK")
    return 0 if not problems else 2


def cmd_tools(args) -> int:
    """Probes each found tool (version + identity): run by a person, never by the console."""
    for name, info in tools.inventory(probe=True).items():
        status = "MISSING" if not info.path else "REJECTED" if info.rejected else "yes"
        print(f"{name:<10} {status:<8} {info.version or '':<8} "
              f"{'privileged' if info.privileged else '':<11} {info.path or ''}"
              + (f"  ({info.rejected})" if info.rejected else ""))
    return 0


def cmd_update_oui(args) -> int:
    oui.DEFAULT_OUI.parent.mkdir(parents=True, exist_ok=True)
    tmp = oui.DEFAULT_OUI.with_suffix(".tmp")
    with urllib.request.urlopen(oui.OUI_URL, timeout=60) as resp:
        tmp.write_bytes(resp.read())
    if not tmp.read_text(encoding="utf-8", errors="replace").startswith("Registry,Assignment"):
        tmp.unlink()
        print("download did not look like the IEEE OUI csv; kept the old file", file=sys.stderr)
        return 1
    os.replace(tmp, oui.DEFAULT_OUI)
    print(f"{len(oui.load_oui())} vendors -> {oui.DEFAULT_OUI}")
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scan", description="Deterministic, scope-guarded network scan engine")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--site", required=True)
    r.add_argument("--engagement", required=True)
    r.add_argument("--range", required=True)
    r.add_argument("--profile", choices=("quick", "standard", "full"), default="quick")
    r.add_argument("--stages")
    r.add_argument("--no-baseline", action="store_true")
    r.add_argument("--no-analyst", action="store_true")   # no model call: the report has no notes
    r.add_argument("--full-web", action="store_true")     # nuclei on every web service, none carried
    r.add_argument("--run-id")                      # the console names the run (20261112_145000)
    r.set_defaults(func=cmd_run)
    e = sub.add_parser("engagement")
    esub = e.add_subparsers(dest="engagement_cmd", required=True)
    n = esub.add_parser("new")
    n.add_argument("--site", required=True)
    n.add_argument("--id", required=True)
    n.add_argument("--approver-name", required=True)
    n.add_argument("--approver-role", required=True)
    n.add_argument("--approver-email", required=True)
    n.add_argument("--ranges", required=True)          # CIDRs this engagement covers, comma-separated
    n.add_argument("--profiles", required=True)        # profiles it covers, comma-separated
    n.add_argument("--from", dest="start", required=True)
    n.add_argument("--to", dest="end", required=True)
    n.add_argument("--approved-on")                     # defaults to today
    n.set_defaults(func=cmd_engagement_new)
    c = esub.add_parser("check")
    c.add_argument("--site", required=True)
    c.add_argument("--id", required=True)
    c.add_argument("--range", required=True)
    c.add_argument("--profile", choices=("quick", "standard", "full"), required=True)
    c.set_defaults(func=cmd_engagement_check)
    b = sub.add_parser("rebuild")
    b.add_argument("run_dir")
    b.add_argument("--site")                            # for an M1 run, or to repeat a recorded site
    b.set_defaults(func=cmd_rebuild)
    r = sub.add_parser("report")
    r.add_argument("run_dir")
    r.add_argument("--site")                            # only for an M1 run that recorded none
    r.set_defaults(func=cmd_report)
    a = sub.add_parser("analyst")
    a.add_argument("run_dir")
    a.add_argument("--site")
    a.set_defaults(func=cmd_analyst)
    i = sub.add_parser("import-harness")
    i.add_argument("harness_run")
    i.add_argument("--site", required=True)
    i.add_argument("--range", required=True)
    i.add_argument("--scanner-ip", required=True)
    i.add_argument("--started", required=True)
    i.add_argument("--oui")
    i.set_defaults(func=cmd_import)
    sub.add_parser("tools").set_defaults(func=cmd_tools)
    sub.add_parser("update-oui").set_defaults(func=cmd_update_oui)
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
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:        # bad site, scope line or engagement, unreadable
        print(f"scan: {exc}", file=sys.stderr)  # run folder, failed download: a message and exit 2,
        return 2                               # never a traceback


if __name__ == "__main__":
    sys.exit(main())
