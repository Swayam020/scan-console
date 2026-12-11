"""Run the selected stages in order, honour dependencies and Stop, and keep run.json current.

After the deterministic `analyse`, two post-scan stages run inside the same engine process, so the
the console shows them live and Stop works between them: `analyst` (advisory notes from the site's
model) and `report` (report.html + report.pdf). Neither can fail the run: the findings written by
`analyse` are the record, and a model that is down or a machine without Chrome is a failed stage
with its reason, never a failed scan. A run.json that does not list them (an older caller) runs
neither.

Auto-fragile hand-off (Z0.2, RZ-1): right after `ports` is saved done or partial, the live hosts are
classified (scanengine/autofragile.py, the ruleset loaded as the ports stage loads it), joined with
the ports stage's own fallback (`counts.auto_fragile_fallback`), recorded in run.json
(`auto_fragile`), put into `ctx.scope` and, through `Guard.widen_scope`, into the guard. Every later
stage filter, tls's own Ctx, the guard's #10 check, inventory and the report read one of the two.
It fails closed. If classify raises, every address with an open port is auto-fragile
("classification failed: <reason>") and `ports` is partial. Any other error in the hand-off (a
widen_scope refusal included) skips every stage after `ports` (versions, smb, web, tls, ssh, and any
probe stage added later) with that reason, and the run is partial. The guard's hand-off flag stays held
then, so it refuses a configured SIEM's read too: wazuh is skipped as refused, saying so (HANDOFF_FAILED_SIEM; the
pen's ruling S1 (a), 30 Nov: the SIEM is optional and such a run is partial anyway). A set already recorded in run.json is applied the same way before the first stage (a
future resume), and one that cannot be applied skips the same stages.

HYPERVISOR-CHECK-30N (step 3): the hand-off first holds the guard's flag (`Guard.hold_handoff`: no tool call until the
widen), then classifies, then, only when the classification did not fall back, lets the guard plan the one gentle read of
each hypervisor-only device (`Guard.hv_plan`, which judges the run folder with the ruleset it loads itself) and runs those
reads (`_hv_reads`: at most HV_MAX_READS at once, a device's reads one after another, new reads stop at HV_BUDGET_S and
every started one is waited for). A device leaves the set only when every one of its reads cleared it; a confirmed one
stays, its product named in its entry. Anything that goes wrong in the read phase keeps every candidate fragile. Then the
one widen; a read still in flight makes the guard refuse it, so the hand-off fails closed (never a hang)."""
import json
import os
import threading
import time
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path
from typing import cast

from scanengine import analyst, autofragile, cdn, estimate as estimates, giveups, exceptions as site_exceptions, \
    hvread, inventory, listen, loadavg, report, rules, samehost, selffix, vulns
from scanengine.analyse import analyse
from scanengine.analyst_validate import AnalystError
from scanengine.grammar import Refused
from scanengine.guard import HV_MAX_READS, Guard, Stopped
from scanengine.estimate import estimate
from scanengine.intensity import clamp_to_ceiling, slots_of
from scanengine.run import (BLOCKED_MARK, BUDGET_REASON, PROBLEM_STATES, WINDOW_FIRST, RunState, budget_skipped,
                            now_iso, private_mkdir)
from scanengine.site import Site, SiteError, scope_sha256
from scanengine.sitelock import LockHeld, acquire_print
from scanengine.stages import (_noop_counts, _noop_revise_estimate, StageContext, confirmed_only,
                               note_not_checked, quiet_snapshot, usable)

STAGE_ORDER = ("discover", "ports", "versions", "smb", "winreg", "web", "login", "tls", "ssh",
               "fragile", "wazuh")
# web needs ports only: it takes candidates from versions.json when that stage ran, else from
# ports.json, so the quick profile (no versions) still runs httpx. login follows web: its targets
# are the web answers httpx already recorded (NEXT 409, CAM-DEFLOGIN-1N). winreg follows smb: it
# reuses smb's per-host OS hint to skip hosts SMB named as not Windows (M6b-win).
DEPENDS = {"ports": "discover", "versions": "ports", "smb": "ports", "winreg": "smb",
           "web": "ports", "login": "web", "tls": "ports", "ssh": "ports", "fragile": "ports"}
# NEXT 343 T8: `fragile` (the guard's tier doors on the devices it judged fragile) after ssh, so every other probe stage has
# ended before a fragile device's first light read; it is after `ports`, so the auto-fragile block skips it (_blocks).


def default_registry() -> dict:
    """The stage name to run-function map the pipeline uses when no registry is given."""
    from scanengine.stages import (discover, fragile, login, ports, smb, ssh, tls, versions, wazuh,
                                   web, winreg)
    return {"discover": discover.run, "ports": ports.run, "versions": versions.run,
            "smb": smb.run, "winreg": winreg.run, "web": web.run, "login": login.run,
            "tls": tls.run, "ssh": ssh.run, "fragile": fragile.run, "wazuh": wazuh.run}


POST_STAGES = ("analyst", "report")     # after analyse, in this order; both need analyse done
# When the auto-fragile set cannot be put in place, every stage after `ports` is skipped, so no
# deep probe can reach a host the scanner could not judge: by construction, so a probe stage added
# to STAGE_ORDER later is skipped too. Only these send nothing to a scanned host (wazuh reads the
# SIEM) and still run when a recorded set could not be applied; after a FAILED hand-off the guard's
# flag stays held and refuses them too, so they are skipped with HANDOFF_FAILED_SIEM (HYPERVISOR-CHECK-30N).
NO_PROBE_STAGES = ("wazuh",)
# NEXT 624b (§4.5): every stage whose calls can reach a scanned host filters the grow-only quiet set before
# each call; a stage added to STAGE_ORDER later is filtered by construction (fail closed), never by memory.
FILTERED_STAGES = tuple(s for s in STAGE_ORDER if s not in NO_PROBE_STAGES)
HANDOFF_FAILED_SIEM = ("refused: the auto-fragile hand-off failed, so the guard still holds its hand-off flag and "
                       "refuses every tool call for the rest of the run, the SIEM read's too")
CLASSIFY_FAILED = "classification-failed"   # the `signature` of a host the classifier never judged
PORTS_FALLBACK = "ports-fallback"           # ... of one the ports stage's fallback named (Z3)
NOTE_SECTIONS = ("summary", "chains", "gaps", "rule_proposals")
HV_BACKSTOP = "hypervisor-backstop"     # the `signature` of a cleared device the versions stage named a hypervisor (T2)
HV_BUDGET_S = 60.0                      # no new hypervisor read starts after this (seconds from the first)
HV_GRACE_S = 15.0                       # then each started read gets this long to end (its own wall is 10 s)
# NEXT 277 (TIME-BUDGET-S-30N, BUDGET-NO-AI-CUT-30N): a site's time budget leaves out, at a stage's boundary and never mid-stage,
# a probe stage whose estimate does not fit in what is left of min(budget, authorised window). Only these may be left out;
# discover and ports are never left out but count; wazuh, vulns, analyse and the post stages (the AI notes, the report) are
# neither left out nor counted. The budget never sets guard.stopped, never kills a stage and changes no rate or timeout.
# NEXT 343 T8 (v6 §5.3 R3-MF-2): `fragile` is judged by its phase bound (fragile_budget_minutes*60 + the guard's derived
# 115.5 s overhead), not an estimate, and only while tiers are on (_fragile_gate).
BUDGET_STAGES = ("versions", "smb", "winreg", "web", "login", "tls", "ssh", "fragile")
BUDGET_COUNTED = ("discover", "ports") + BUDGET_STAGES
_monotonic = time.monotonic                 # the budget's clock: a wall-clock jump never skips or admits a stage
POLL_S = 0.2                            # how often a post stage looks at Stop while it waits


def _attempt(stage, func) -> None:
    """Run one stage and record its result; a Stop marks it stopped, a guard refusal or any error marks it failed (fail closed)."""
    try:
        result = func()
        stage.state, stage.reason, stage.counts = result.state, result.reason, result.counts
    except Stopped as exc:
        stage.state, stage.reason = "stopped", exc.stage_reason   # a user's Stop, or a closed window
        # NEXT 255: a stage that kept what finished before the Stop (versions' per-host calls) says so in its counts;
        # the state stays "stopped" and its reason the Stop's
        kept = getattr(exc, "counts", None)
        if isinstance(kept, dict):
            stage.counts = dict(kept)
    except Refused as exc:
        stage.state, stage.reason = "failed", f"guard refused: {exc}"
    except Exception as exc:  # broad: fail closed: any stage bug is a failed stage; the engine and run.json survive
        stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"


def _load_counts() -> dict:
    """NEXT 514: the scanner's own load as a stage starts (loadavg.snapshot), as counts. A read
    that cannot be made records nothing and never stops a stage."""
    try:
        return loadavg.snapshot()
    except Exception:  # noqa: BLE001  # broad: best effort: a broken loadavg read records nothing; it never stops a stage
        return {}


def _record_raw_left(stage, guard) -> None:
    """NEXT 388(b): the web stage's `raw_scrub_failed`, the results files that still hold raw data after one more try
    (Guard.raw_left), recorded only when there is one; the report says so. A guard with no such count (a test's stand-in)
    or one that fails records nothing: a count must never stop the run."""
    try:
        left = guard.raw_left()
    except Exception:  # noqa: BLE001  # broad: best effort: a guard that cannot report raw_left records no count; never stops the run
        return
    if type(left) is int and left > 0:
        stage.counts = dict(stage.counts or {}) | {"raw_scrub_failed": left}


def _counts_in(name: str, state: RunState, ctx: StageContext) -> dict:
    """What `estimate` needs, from the upstream stages' recorded counts (discover `live`, ports
    `with_open`) and the run's own inputs; {} when an upstream count is not there, which is no
    estimate (scanengine.estimate)."""
    def up(stage: str, key: str):          # what DEPENDS accepts: an upstream done or partial
        s = state.stages.get(stage)
        return (s.counts or {}).get(key) if s is not None and s.state in ("done", "partial") \
            else None

    if name == "discover":
        from scanengine.stages import discover
        try:
            return {"targets": len(discover._sweep_list(ctx))}
        except (ValueError, TypeError, AttributeError):
            # fail closed: a context that cannot list its sweep has no estimate; the stage still runs
            return {}
    if name == "ports":
        live = up("discover", "live")
        if live is None:
            return {}
        naabu = usable(ctx, "naabu") is not None
        out = {"hosts": live, "naabu": naabu, "ports": ctx.profile.get("top_ports", 100)}
        # the extra call's ports from the helper the ports stage calls, with the stage's own inputs
        # (Z4); a broken ruleset bills what the stage then scans and records why. Billed on every
        # live host: an upper bound on probes, not strictly on time (DQ1: the site-fragile hosts'
        # own call runs after it at its per-device rate, plus one tool start; small, not billed)
        extra, why = autofragile.extra_ports_or_why(ctx.profile, ctx.ports_extra, ctx.config_dir,
                                                    ctx.site_rules, naabu)
        out["extra"] = len(extra)
        if why:
            out["basis"], out["extra_error"] = "signature_ports_failed", why
        return out
    with_open = up("ports", "with_open")
    if name == "vulns":
        # NEXT 513: the local KB lookup's count is the hosts with an open port (a service only exists
        # there); like the other deep stages it needs ports done or partial, and ports.json's
        # confirmed list is the exact count when readable, else ports' recorded count. A fragile
        # host gets no version probe (versions.run), so its ports carry no product or CPE to match:
        # leave those hosts out of the estimate (review minor 3)
        if with_open is None:
            return {}
        table = _confirmed_or_none(ctx)
        if table is not None:
            return {"with_open": sum(1 for ip, ps in table.items()
                                     if ps and not ctx.scope.is_fragile(ip)), "basis": "exact"}
        # ports.json unreadable: the ports stage's recorded count is the base, less the fragile
        # hosts with ports the versions stage recorded (same ports.json universe); without that
        # count there is no cheap way to split them, so the recorded total stands
        fragile = up("versions", "fragile_skipped")
        if (isinstance(with_open, int) and not isinstance(with_open, bool)
                and isinstance(fragile, int) and not isinstance(fragile, bool)):
            with_open = max(0, with_open - fragile)
        return {"with_open": with_open, "basis": "share"}
    if name == "winreg":
        # minor 5: the stage logs into the clause's approved hosts that have a confirmed 445/tcp,
        # at most max_hosts of them, and each may hold the reader for its timeout plus the guard's
        # grace: the count the estimate bills. No cred block or no clause means the stage skips
        # itself, so it is billed no time; a count that cannot be read is no estimate.
        from scanengine.engagement import cred_hosts as _cred_hosts
        from scanengine.stages import winreg as _winreg
        if ctx.creds is None or ctx.engagement is None:
            return {"hosts": 0, "timeout_s": 0, "basis": "exact"}
        approved = _cred_hosts(ctx.engagement, ctx.scope, _winreg.METHOD)
        if approved is None or ctx.engagement.credentialed is None:
            return {"hosts": 0, "timeout_s": 0, "basis": "exact"}
        try:
            with_445 = _winreg._with_445(ctx)
        except (OSError, ValueError, TypeError, AttributeError):
            return {}
        clause = ctx.engagement.credentialed
        hosts = sum(1 for ip in approved if ip in with_445)
        return {"hosts": min(hosts, clause.max_hosts), "timeout_s": clause.timeout_s,
                "basis": "exact"}
    if with_open is not None and state.stages["ports"].state == "partial":
        # R29: a failed confirmation group's hosts get no deep probe, so the share counts only the
        # hosts with a confirmed port (ports' own with_open counts them all)
        try:
            table = confirmed_only(_read_json(ctx, "ports.json"))
            with_open = with_open if table is None else sum(1 for ps in table.values() if ps)
        except (OSError, ValueError, TypeError, AttributeError):
            # an unreadable file keeps the recorded count
            pass
    if with_open is None:
        return {}
    out = {"with_open": with_open, "basis": "share"}     # the spec 4 shares, unless exact below
    exact = _exact_inputs(name, ctx)
    if exact is not None:
        out |= {**exact, "basis": "exact"}
    if name == "web":
        out["nuclei"] = bool(ctx.profile.get("nuclei", False))   # quick: httpx only
        # B2's split runs only with more than one nuclei slot and a usable httpx and templates dir
        # (web.py: R18 falls back to -as otherwise); a tag map that cannot be read is not known here
        tree = ctx.templates_dir is not None and Path(ctx.templates_dir).is_dir()
        out["web_split"] = (slots_of(ctx.intensity, "nuclei") > 1
                            and usable(ctx, "httpx") is not None and tree)
    return out


def _read_json(ctx: StageContext, name: str):
    path = ctx.run_dir / name
    return json.loads(path.read_text()) if path.exists() else None


def _confirmed_or_none(ctx: StageContext):
    """NEXT 513: ports.json's confirmed port table, None when it is absent or unreadable (the
    caller then uses the recorded count, as the R29 paths below do)."""
    try:
        return confirmed_only(_read_json(ctx, "ports.json"))
    except (OSError, ValueError, TypeError, AttributeError):
        # an unreadable file keeps the recorded count
        return None


def _exact_inputs(name: str, ctx: StageContext) -> dict | None:
    """The stage's own input count as it will select it, read-only from the run files and the
    stages' own helpers (the versions stage's host filter, web._candidates, tls.targets); ports.json
    is read through confirmed_only (R29), so a port whose confirmation failed is not counted, as the
    stages do not probe it. None when a file is missing or unreadable, which falls back to the
    spec 4 shares."""
    try:
        ports = confirmed_only(_read_json(ctx, "ports.json"))     # R29: what the stages probe
        if name == "versions" and ports is not None:
            return {"hosts": sum(1 for ip, ps in ports.items()
                                 if ps and not ctx.scope.is_fragile(ip))}
        if name == "web" and ports is not None:
            from scanengine.stages import web
            keep = lambda t: {ip: v for ip, v in t.items()   # noqa: E731
                              if not ctx.scope.is_fragile(ip)}
            versions = _read_json(ctx, "versions.json")
            # what web.run selects (web._candidates, read only)
            cands = web._candidates(keep(versions) if versions is not None else None, keep(ports))
            # the URLs each device's unit probes, in address order (web.run's per-device units),
            # ints only: web.run probes an address's URLs bare when the site owns it or no name
            # points at it, and once more for each name that resolved to it (NEXT 72 a). Every name
            # URL is billed as if httpx confirms it; one it does not confirm is never called.
            per_device: dict[str, int] = {}
            for ip, _url in cands:
                names = len(ctx.scope.name_addresses.names_for(ip))
                bare = 1 if ctx.scope.in_site(ip) or not names else 0
                per_device[ip] = per_device.get(ip, 0) + bare + names
            # NEXT 345: the URLs web.run's own probe-only httpx call asks (bare-address side only), from ports.json
            # with its unconfirmed rows (a host holding one gets none); the services they turn up are not billed here.
            # Without a usable httpx web.run makes no probe call, so none is billed (345 r1, safety minor 3).
            # Billed at HTTPX_S_PER_URL (0.31 s, measured on web candidates that answer); a silent probe-only port
            # costs ~2 s of wall time (https then http, 10 s each, 10 threads), so a mostly silent list can run ~6x
            # over this bill, up to PROBE_TIMEOUT (spec 345 MF-4 chose the measured rate; P11 measures).
            probe_n = 0
            if usable(ctx, "httpx") is not None:
                raw = _read_json(ctx, "ports.json")
                probe = web.probe_only(keep(versions) if versions is not None else None, keep(raw))
                probe_n = sum(1 for ip, _url in probe if web.bare_side(ctx.scope, ip))
            return {"services": len(cands), "device_urls": list(per_device.values()), "probe_only": probe_n}
        if name == "tls":
            from scanengine.stages import tls
            todo = tls.targets(ctx)
            if todo is None:
                return None
            # the calls tls.run makes (ints only): an unknown STARTTLS service and a database that refused this
            # computer (NEXT 327) are skipped before any call (tls.skip_reason, as tls._plan); plain targets join a
            # mass call, by host per call under `scale` and one call otherwise; each name target is a testssl of its own
            refused = tls.refused_databases(ctx)
            run = [t for t in todo if tls.skip_reason(t, refused) is None]
            plain = [t for t in run if t[3] is None]
            rounds = tls.rounds_by_host(
                cast(list[tuple[str, int, str | None, str | None]], plain)) \
                if ctx.intensity.preset == "scale" else [plain]
            # NEXT 341: how many of each call's targets are RDP (nmap's ms-wbt-server/rdp, or port 3389 whatever the name):
            # testssl over RDP runs far longer than over a web server (estimate.TLS_S_PER_RDP_WAVE)
            def rdp(ts):
                return sum(1 for t in ts if tls._service_name(t[2]) in ("ms-wbt-server", "rdp") or t[1] == 3389)
            return {"targets": len(todo), "round_sizes": [len(r) for r in rounds], "named": len(run) - len(plain),
                    "rdp_rounds": [rdp(r) for r in rounds], "rdp_named": rdp([t for t in run if t[3] is not None])}
    except Exception:  # broad: best effort: an unreadable run file gives no exact count; the caller uses the spec shares
        return None
    return None


def _seconds(stage) -> int | None:
    """finished - started in whole seconds, None when either stamp is missing or unreadable."""
    try:
        return max(0, int((datetime.fromisoformat(stage.finished)
                           - datetime.fromisoformat(stage.started)).total_seconds()))
    except (TypeError, ValueError):
        return None


def run_pipeline(state: RunState, ctx: StageContext, oui_table: dict,
                 registry: dict | None = None) -> RunState:
    """Run the stages in STAGE_ORDER, skipping any that is stopped, blocked, missing a dependency or over the time budget.
    Each stage's state is saved as it goes; returns the final RunState."""
    registry = registry or default_registry()
    if not _tiers_on(ctx.guard):
        # NEXT 343 T8 review r0 MF-2 (spec v6 §5.4, I5): while the tiers are off there is no `fragile` stage at all. A caller
        # that planned one (a profile naming it, a state built from STAGE_ORDER) gets no row in run.json, so the report and the
        # console page are the ones a run without the stage has; the CLI and the console form leave it out too.
        state.stages.pop("fragile", None)
    state.intensity = asdict(clamp_to_ceiling(ctx.intensity)[0])   # the first save below records it
    blocked = _apply_recorded(state, ctx)   # why the deep stages may not run, or None
    listener = None
    classifier = _self_fix_start(state, ctx)   # NEXT 624c2: wraps ctx.guard in record mode, else None
    try:
        listener = listen.begin(state, ctx)  # NEXT 495: the listener's thread, if this run listens (§6.1, MINOR 1)
        blocked, vulns_devices = _stages(state, ctx, oui_table, registry, blocked, listener, classifier)
    finally:
        if classifier is not None:
            try:
                state.self_fix = classifier.finish()   # §8: the record, even when a stage stopped the run
            except Exception:  # broad: a record that cannot be written must not skip the listener's finish (§6.4)
                state.self_fix = None
        if listener is not None:
            listener.finish()               # §6.4: the Event and the join on every exit path, before analyse
    final = state.stages["analyse"]
    final_load = _load_counts()   # NEXT 514: analyse is scan work too; the report names it with the stages
    final.state, final.started = "running", now_iso()
    final.counts = dict(final_load)
    state.save(ctx.run_dir)
    try:
        analysed = analyse(ctx.run_dir, ctx.config_dir, ctx.scope, oui_table,
                               state.range, state.profile, site_rules=ctx.site_rules,
                               coverage=getattr(ctx.site, "coverage", None),
                               scope_sha256=_scope_now(ctx.site),
                               exceptions=_site_exceptions(ctx.site), today=date.today(),
                               devices=vulns_devices)             # NEXT 513: reuse the vulns stage's built inventory
        # NEXT 514: the load analyse started under is merged over its own counts, as estimate_s is
        final.counts = dict(final_load) | analysed if isinstance(analysed, dict) else analysed
        final.state = "done"
    except Exception as exc:  # broad: fail closed: an analyse bug is a failed stage; the run and findings survive
        # fail closed: an analyse bug is a failed analyse stage; the run and the stages' findings survive
        final.state, final.reason = "failed", f"{type(exc).__name__}: {exc}"
    final.finished = now_iso()
    state.save(ctx.run_dir)
    for name in POST_STAGES:
        if name in state.stages:
            _post_stage(state, ctx, name)
    state.state = "stopped" if cast(Guard, ctx.guard).stopped else (
        "partial" if failed_scan_stages(state) or budget_skipped(state) or blocked is not None else "done")
    state.finished = now_iso()
    state.save(ctx.run_dir)
    return state


def _self_fix_start(state, ctx):
    """NEXT 624c2: the classifier and its guard proxy, or None. Only `record` runs: the site load refuses `on`
    until 624d, and a context without a site (a test, an import) records nothing. A classifier that cannot be
    built is no classifier: self-fix must never fail a run."""
    site = getattr(ctx, "site", None)
    if getattr(site, "self_fix", "off") != "record":
        return None
    classifier = selffix.Classifier.open(ctx.guard, getattr(state, "tools", None) or {}, ctx.run_dir)
    if classifier is None:
        return None
    ctx.guard = selffix.Observer(ctx.guard, classifier)
    return classifier


def _window_left(guard):
    """The authorised window's seconds left, or None when unknown (the guard's own best effort)."""
    try:
        got = guard.window_left() if callable(getattr(guard, "window_left", None)) else None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None
    return got if type(got) in (int, float) else None


def _self_fix_fold(classifier, name: str, stage) -> None:
    """After a stage: its left-out quiet rows, the rows a failed or stopped stage lost (C4, never versions,
    whose own failed rows say it), and the ports stage's observed `filtered_after_open` (§4.8). The record
    call never raises (C6: the fragile stage's own rows stay out; the list is not widened)."""
    classifier.fold(name, stage.counts, stage.state)


def _stages(state, ctx, oui_table: dict, registry: dict, blocked: str | None,
            listener: "listen.Listener", classifier=None) -> tuple[str | None, list | None]:
    """The stage loop and the vulns step, moved out of run_pipeline so its own try/finally can end the listener
    (§6.4: finish after the vulns stage and before analyse). `blocked` is the first why-the-deep-stages-may-not-run
    reason, carried in and out; listener tracks the hand-off and Stop for the passive listener (NEXT 495)."""
    handoff_failed = False                  # the hand-off ran and failed: the guard's flag is still held
    budget_s = getattr(ctx, "time_budget_s", None)
    used = 0.0                              # the counted stages' own monotonic durations (BUDGET_COUNTED)
    for name in STAGE_ORDER:
        ctx.fix_until = ctx.fix_allowance = None
        stage = state.stages.get(name)
        if stage is None:
            continue
        if cast(Guard, ctx.guard).stopped:
            stage.state, stage.reason = "stopped", "run stopped before this stage"
            state.save(ctx.run_dir)
            continue
        if handoff_failed and name in NO_PROBE_STAGES and ctx.siem is not None:   # review 45a27305 SHOULD-1
            stage.state, stage.reason = "skipped", HANDOFF_FAILED_SIEM
            state.save(ctx.run_dir)
            continue
        if blocked is not None and _blocks(name):
            stage.state, stage.reason = "skipped", blocked
            state.save(ctx.run_dir)
            continue
        dep = DEPENDS.get(name)
        if dep and (dep not in state.stages or state.stages[dep].state not in ("done", "partial")):
            stage.state, stage.reason = "skipped", f"needs {dep}"
            state.save(ctx.run_dir)
            continue
        # Z0: the estimate goes in at start, from the upstream counts, and is merged back into every
        # replacement of stage.counts below (a stage's own report, its result, a stop or a failure)
        basis = None
        try:
            cin = _counts_in(name, state, ctx)
            basis = cin.get("basis")
            # NEXT 624c2 (§6): budget judgement on the guard's current values, not the run's opening ones
            live = (ctx.guard.current_intensity()
                    if callable(getattr(ctx.guard, "current_intensity", None)) else None)
            est = estimate(name, cin, live or ctx.intensity)
        except Exception:  # broad: best effort: an estimate must never stop a scan stage; None means it runs
            est = None
        extra: dict[str, object] = {} if est is None else {"estimate_s": est}
        # NEXT 514: the scanner's own load at this stage's start, merged through every replacement
        # of stage.counts below (mid-stage report_counts, the stage's result, a stop or a failure)
        extra |= _load_counts()
        if est is not None and basis:
            extra["estimate_basis"] = basis
            if cin.get("extra_error"):
                extra["estimate_extra_error"] = cin["extra_error"]
        if name == "fragile":               # NEXT 343 T8: shadow mode, its own budget setting, its phase bound
            gate = _fragile_gate(state, ctx, budget_s, used)
            if gate is not None:
                stage.state, stage.reason = gate
                state.save(ctx.run_dir)
                continue
        elif budget_s is not None and name in BUDGET_STAGES:
            # NEXT 277: after the Stop check, the auto-fragile block and DEPENDS, so it never overrides them
            skip = _over_budget(est, budget_s, used, ctx.guard)
            if skip is not None:
                stage.state, stage.reason = "skipped", skip
                state.save(ctx.run_dir)
                if name == "versions" and state.hypervisor is not None:
                    # final a28277d5 MUST-1: a clear needs versions to back it; with versions left out for time the backstop
                    # still runs (it reads a skipped versions as unbacked and widens every cleared device back to fragile)
                    # before smb, web, tls and ssh; the first block reason stands, as after a versions that ran
                    back = _backstop(state, ctx, stage)
                    blocked = blocked if blocked is not None else back
                continue
            if est is None:                 # pen ruling (b): an unknown is no evidence of an overrun; it runs
                extra["time_budget"] = "not judged"
        stage.state, stage.started = "running", now_iso()
        stage.counts = dict(extra)
        state.save(ctx.run_dir)

        def report_counts(counts, _stage=stage, _state=state, _dir=ctx.run_dir, _extra=extra):
            _stage.counts = dict(counts) | _extra
            _state.save(_dir)

        start_estimate = extra.get("estimate_s")      # the stage-start value, before any revision
        def revise_estimate(seconds, _stage=stage, _state=state, _dir=ctx.run_dir, _extra=extra,
                            _start=start_estimate, *, add_to_start=False, label="carry"):
            """NEXT 641b: let a stage revise its own estimate (e.g., once web carry plan is known).
            NEXT 347: `add_to_start` makes it the stage-start estimate plus `seconds` (the ports stage's NodePort
            bound, at plan time); with no int start estimate there is nothing to add to and nothing is revised.
            `label` is what estimate_revised records."""
            if type(seconds) is not int or seconds < 0:
                return
            if add_to_start:
                if type(_start) is not int:
                    return
                seconds += _start
            if seconds > 10 ** 8:
                # int >= 0 only (bool is a subclass of int, so `type is int` rejects True/False);
                # the cap keeps a huge value out of run.json (json refuses ints over 4300 digits)
                return
            # estimate_first_s is the stage-START value (run.py COUNTS_NOT_SHOWN): _start is captured
            # before any revision, so a None start stays unset even after two valid revisions.
            if "estimate_first_s" not in _extra and _start is not None:
                _extra["estimate_first_s"] = _start
            _extra["estimate_s"] = seconds
            _extra["estimate_revised"] = label
            _stage.counts = dict(_stage.counts or {}) | _extra
            _state.save(_dir)

        ctx.report_counts = report_counts
        ctx.revise_estimate = revise_estimate
        t0 = _monotonic()
        if classifier is not None:              # NEXT 624c2 (§6, §8): the stage's own fix deadline and allowance
            classifier.start_stage(name)
            ctx.fix_until = selffix.fix_until(t0, _window_left(ctx.guard),
                                              None if budget_s is None else budget_s - used)
            ctx.fix_allowance = selffix.allowance(est)
        _attempt(stage, lambda: registry[name](ctx))
        if name in BUDGET_COUNTED:
            used += max(0.0, _monotonic() - t0)
        stage.finished = now_iso()
        stage.counts = dict(stage.counts or {}) | extra
        if classifier is not None:
            _self_fix_fold(classifier, name, stage)
        if name == "fragile":
            _fragile_record(state, ctx, stage)
        if name == "web":
            _record_raw_left(stage, ctx.guard)
        if name == "ports" and (stage.counts or {}).get("scanner") == "naabu+nmap":
            # GIVEUP-1: the sweep mode naabu ran in (the guard passes -s s when it is privileged)
            stage.counts["naabu_mode"] = \
                "syn" if (state.tools.get("naabu") or {}).get("privileged") else "connect"
        if name in ("web", "ports", "versions"):    # GIVEUP-1: what the tools said they gave up on
            try:
                stage.counts |= giveups.stage_counts(ctx.run_dir, name, state.tools,      # NEXT 440: the budget's rows
                                                     stopped=stage.counts.get("give_up_stopped")) or {}
            except Exception:  # broad: best effort: give-up counts are best effort; never fails or changes a stage
                pass
        if (actual := _seconds(stage)) is not None:
            stage.counts["actual_s"] = actual
        state.save(ctx.run_dir)
        if name == "versions" and state.hypervisor is not None:
            back = _backstop(state, ctx, stage)        # HYPERVISOR-CHECK-30N T2, before smb, web, tls and ssh
            blocked = blocked if blocked is not None else back
        if name == "ports" and stage.state in ("done", "partial"):
            # review b077071e N2: no hypervisor read when the deep stages are skipped anyway
            handed = _hand_off(state, ctx, oui_table, stage, read=blocked is None)
            handoff_failed = handed is not None
            listener.handoff_done(handed is not None)   # §6.5: a failed hand-off pauses the listener
            blocked = blocked if blocked is not None else handed   # the first reason stands
            if blocked is None:                     # NEXT 343 T7a-1 (MF5): the guard's tier plan, in its own try
                _tier_build(state, ctx, stage)
            else:
                _tier_none(state, ctx, "no tier plan: the hand-off failed or the deep stages are blocked")

    # NEXT 641b N2: the two hooks above are closures over the stage just run; reset them at the
    # loop's end so no later caller (a post stage, a held ctx) can rewrite that stage's counts.
    # Assign the instance attributes (the class defaults would bind as methods): the no-op defaults.
    ctx.report_counts = _noop_counts
    ctx.revise_estimate = _noop_revise_estimate
    ctx.fix_until = ctx.fix_allowance = None      # NIT-3: no stage's deadline outlives the stage loop
    vulns_devices = None
    if "vulns" in state.stages:
        vulns_devices = _vulns_stage(state, ctx, oui_table)
    return blocked, vulns_devices


def _over_budget(est, budget_s: int | float, used: float, guard) -> str | None:
    """NEXT 277: the skip reason when a stage estimated at `est` s would not finish inside what is left of the budget or of the
    authorised window (guard.window_left), whichever ends first; None when it fits or its time is not known. A window end nearer
    than the budget's, or at the same time, names itself (NEXT 281 change request): the window is the hard cut."""
    if est is None:
        return None
    left = budget_s - used
    try:
        window = guard.window_left() if callable(getattr(guard, "window_left", None)) else None
    except Exception:  # broad: best effort: an unreadable window is unknown here; the budget alone judges and the guard still stops
        window = None
    if window is not None and window <= left:
        if est <= window:
            return None
        return f"{WINDOW_FIRST}: about {_dur(est)} needed, {_dur(window)} left"
    if est <= left:
        return None
    return f"{BUDGET_REASON}: about {_dur(est)} needed, {_dur(left)} left of {_dur(budget_s)}"


def _tiers_on(guard) -> bool:
    """`guard.tiers_on` is exactly True, read now; a guard without the flag, or one that raises, is off (fail closed)."""
    try:
        return getattr(guard, "tiers_on", False) is True
    except Exception:  # broad: a flag it cannot read is off
        return False


_UNREAD = object()       # _fragile_gate: a guard without `tier_sources` (not None: the budget checks follow)


def _no_plan(record) -> bool:
    """Whether a guard's tier record says it has no plan: exactly a dict with no `devices` key (Guard.tier_record's
    {"error": ...}). Anything else (a plan, a `devices` key of any value, a record that is not a dict) is not known to
    be no plan, so the gate's budget checks follow."""
    return type(record) is dict and "devices" not in record


def _fragile_gate(state: RunState, ctx: StageContext, budget_s, used: float) -> tuple[str, str] | None:
    """NEXT 343 T8 (spec v6 §5.3, §5.4; I5, I17): (the stage's state, why) when the `fragile` stage does not start, or
    None; the state is "skipped" except where lane r1 sfh MINOR-3 below says "failed". In this order, after the
    Stop check, the auto-fragile block and DEPENDS: tiers off (`guard.tiers_on` not exactly True, or it raises) is SHADOW
    and touches nothing: no cap, no budget asked, no record. A fragile_budget_minutes the stage cannot read, or a site time
    budget (or the authorised window) with less left than the phase bound (`_over_budget(minutes*60 + TIER_PHASE_OVERHEAD_S)`, R3-MF-2): the
    guard's plan is capped to leave_alone (narrow-only, audited by the guard) and run.json `fragile` records every device
    left out with why. The reasons `run.budget_skipped` reads carry the budget prefix (review r0 nit 2: a setting that did
    not read leaves the run partial too, never "done"). T11 spec review SHOULD-4: a guard given no tier sources (exactly
    None: a site with no fragile mode, leave-alone, or settings that did not read) has no tier plan and the stage would
    touch nothing, so it is the stage's own NO_SOURCES skip before any budget is asked: no cap, no record, no budget
    prefix, the run not made partial. A `tier_sources` that is missing is not None (the budget checks follow as before),
    and one whose read raises is a budget that cannot be judged (capped, partial; fail closed). Safety review r1 nit 2:
    the skip also needs the guard to have no plan (`_no_plan` of its tier record); sources gone after a plan was built,
    or a record that raises or is not a dict without `devices`, go through the budget checks (the cap path). Lane r1 sfh
    MUST-1: the authorised window is asked even when the site has no time budget (the window alone against the bound).
    Lane r1 sfh MINOR-3: the no-sources reason says why (`_no_sources`); a gap fails the stage. NIT-2: a tier record
    that raises is worded as the plan, not the budget. Never raises."""
    from scanengine.stages import fragile
    if not _tiers_on(ctx.guard):
        return "skipped", fragile.SHADOW
    minutes = None
    why: str | None = None
    left_out: str = ""
    judged = "the guard's tier plan"                # NIT-2: what a read that raises was judging, for its words
    try:
        # SHOULD-4: exactly None only; a missing attribute is not None, and a read that raises is the except below.
        # Safety review r1 nit 2: and only with no plan (the guard's record a dict without `devices`); a plan built
        # before the sources went, or a record it cannot read, is narrowed by the budget checks below (fail closed)
        if getattr(ctx.guard, "tier_sources", _UNREAD) is None and _no_plan(cast(Guard, ctx.guard).tier_record()):
            return _no_sources(state)
        judged = "the phase budget"
        minutes = fragile.budget_minutes(ctx)
        if minutes is None:
            # review r0 nit 2: a setting that did not read is a stage left out like a time-budget skip, so the run is
            # partial and the report cover names it (run.budget_skipped/left_out_labels read the budget prefix)
            why, left_out = f"{BUDGET_REASON}: {fragile.BAD_BUDGET}", fragile.BAD_BUDGET
        else:
            # lane r1 sfh MUST-1: the authorised window is asked whether or not the site has a time budget; with none,
            # the window alone judges the phase bound (an unbounded budget, nothing used), so a phase whose final checks
            # the window would cut never starts
            limit, spent = (budget_s, used) if budget_s is not None else (float("inf"), 0.0)
            why, left_out = _over_budget(fragile.phase_bound_s(minutes), limit, spent, ctx.guard), fragile.TIME
    except Exception as exc:  # broad: fail closed: a budget it cannot judge starts nothing
        left_out = f"{judged} could not be judged ({type(exc).__name__}): no fragile device was touched"
        why = f"{BUDGET_REASON}: {left_out}"     # review r0 nit 2: partial, not "done", for the same reason
    if why is None:
        return None
    cap_failed = fragile.cap(ctx.guard)
    state.fragile = fragile.left_out(ctx.guard, left_out, minutes)
    if cap_failed:                              # SFH-9D ST1: a cap that raised is recorded (its type only), not swallowed
        state.fragile["cap_failed"] = cap_failed
    _plan_copy_now(state, ctx)
    return "skipped", why


def _no_sources(state: RunState) -> tuple[str, str]:
    """Lane r1 sfh MINOR-3 (safety final MINOR-3): why a guard with no tier sources and no plan has none, from run.json
    fragile_settings (the CLI records them, and any sources build error, before the guard is built). Allow-only: exactly
    a record that read (a dict, `error` present and None, no `tier_sources_error`) whose mode is leave-alone is the
    site's own choice, skipped with area_words.FRAGILE_LEFT_ALONE ("not part of this scan"; the run not partial). A
    setting that did not read (`error` text), a sources build that raised (`tier_sources_error` text) and any record it
    cannot read are a gap: "failed" with why (the run partial), run.json `fragile` the error record. No record at all
    (None: a caller that resolved no settings, tests and older callers; the CLI always records) keeps NO_SOURCES, a skip.
    Never raises."""
    from scanengine.area_words import FRAGILE_LEFT_ALONE
    from scanengine.stages import fragile
    rec = state.fragile_settings
    if rec is None:
        return "skipped", fragile.NO_SOURCES
    why = fragile.UNEXPLAINED
    if type(rec) is dict:
        error, built = rec.get("error"), rec.get("tier_sources_error")
        if type(error) is str and error:
            why = f"{fragile.SETTINGS_UNREAD}: {error}"
        elif type(built) is str and built:
            why = f"{fragile.NO_PLAN_BUILD}: {built}"
        elif "error" in rec and error is None and built is None and rec.get("mode") == "leave-alone":
            # N2: FRAGILE_LEFT_ALONE only when the site itself chose it, not when engagement/cli lowered it
            said = rec.get("said") or {}
            if said.get("site") == "leave-alone":
                return "skipped", FRAGILE_LEFT_ALONE
            # engagement or --fragile lowered it: still a skip, but say which
            who = next((w for w, m in said.items() if m == "leave-alone"), "engagement or --fragile")
            return "skipped", f"fragile mode leave-alone: {who} set leave-alone"
    state.fragile = {"error": why}
    return "failed", why


def _fragile_record(state: RunState, ctx: StageContext, stage) -> None:
    """After the `fragile` stage, whatever its end: its record leaves the counts for run.json `fragile` (it is no count),
    and run.json's copy of the tier plan becomes the guard's live plan (the moves its doors made). Lane r1 sfh MINOR-5: a
    stage "stopped" while the guard is not (the authorised window ended under it, WindowEnded: nobody pressed Stop) left
    devices partly checked, so it is "partial" (its reason kept) and the run is partial, never "done". MINOR-1: the stage's
    own error record ({"error": ...}: tier sources but no plan) is run.json `fragile` too; MINOR-4: a stage that was not
    skipped and left no record gets {"error": "no fragile record: the stage <state>: <reason>"}. Never raises."""
    if stage.state == "stopped" and getattr(ctx.guard, "stopped", False) is not True:
        stage.state = "partial"
    try:
        counts = stage.counts if isinstance(stage.counts, dict) else {}
        from scanengine.stages import fragile
        record = counts.pop(fragile.RECORD, None)
        if isinstance(record, dict) and isinstance(record.get("devices"), list):
            state.fragile = record
        elif isinstance(record, dict) and set(record) == {"error"} and isinstance(record["error"], str):
            state.fragile = record                  # lane r1 sfh MINOR-1: the stage's own error record (no tier plan)
        elif stage.state != "skipped":
            # lane r1 sfh MINOR-4: a stage that ran (or failed, or was stopped) and left no record says so in run.json
            state.fragile = {"error": f"no fragile record: the stage {stage.state}: {stage.reason}"}
    except Exception as exc:  # broad: fail closed: a record it cannot make is the error record
        state.fragile = {"error": f"no fragile record: {type(exc).__name__}: {exc}"}
    _plan_copy_now(state, ctx)


def _plan_copy_now(state: RunState, ctx: StageContext) -> None:
    """run.json's copy of the tier plan becomes the guard's live one, when the guard has a plan (with none, the copy
    _tier_build wrote, and its reason, stays: nothing reads the copy back); a record it cannot read is the error record."""
    try:
        now = cast(Guard, ctx.guard).tier_record()
    except Exception as exc:  # broad: fail closed: a plan it cannot read is the error record; the copy stays
        state.fragile_tiers = {"error": f"no tier plan: {type(exc).__name__}: {exc}"}
        return
    if isinstance(now, dict) and isinstance(now.get("devices"), list):
        state.fragile_tiers = now


def _dur(seconds) -> str:
    from scanengine.estimate import duration_text
    return duration_text(max(0, round(seconds)))


def _blocks(name: str) -> bool:
    """Whether `name` is skipped while the auto-fragile set is not in place: every stage after
    `ports` in STAGE_ORDER except NO_PROBE_STAGES (fail closed for any stage added later)."""
    after = STAGE_ORDER[STAGE_ORDER.index("ports") + 1:]
    return name in after and name not in NO_PROBE_STAGES


def _widen(ctx: StageContext, ips) -> None:
    """The scope with `ips` added as auto-fragile, into the stages' context and then the guard
    (`Guard.widen_scope`, which refuses anything but a superset). Raises on any failure."""
    if not isinstance(ips, dict):
        raise TypeError(f"an auto-fragile set is a mapping of addresses, not {type(ips).__name__}")
    ctx.scope = ctx.scope.with_auto_fragile(list(ips))      # a non-IPv4 entry raises ValueError
    cast(Guard, ctx.guard).widen_scope(ctx.scope)


def _apply_recorded(state: RunState, ctx: StageContext) -> str | None:
    """A set run.json already holds (a future resume, RZ-1 reload b), put in place before the
    first stage; None when there is none or it applied, else why the deep stages may not run."""
    if state.auto_fragile is None or state.auto_fragile == {}:
        return None
    try:
        _widen(ctx, state.auto_fragile)
    except Exception as exc:  # broad: fail closed: no deep stage without the recorded auto-fragile set
        return (f"recorded auto-fragile set could not be applied ({type(exc).__name__}: {exc})"
                f"{BLOCKED_MARK} the scanner judged fragile")
    return None


def _classified(ctx: StageContext, oui_table: dict) -> tuple[dict, str | None]:
    """_classified_with without the ruleset."""
    found, why, _ = _classified_with(ctx, oui_table)
    return found, why


def _classified_with(ctx: StageContext, oui_table: dict) -> tuple[dict, str | None, object]:
    """(..., the ruleset classify judged with, or None when it fell back: NEXT 168 R4 Q4 records it). Otherwise:
    (the classifier's {ip: {signature, why}}, None), or, when loading the ruleset (as
    autofragile.extra_ports_or_why loads it) or classifying raises, (every address with an open
    port in ports.json, unconfirmed ports included, as CLASSIFY_FAILED, the reason). A ports.json
    that cannot be read then raises: the hand-off fails closed on it."""
    try:
        ruleset = rules.load_layers(Path(ctx.config_dir) / "rules.yml", ctx.site_rules)
        # FIX 1 MUST-1 (+ round 2 (c)): no port the extra calls send takes a mark away, signature ports included,
        # except a port network-bgp's ports_none names (NEXT 339, decisions-log)
        # NEXT 347: plus the NodePort range where the ports stage's NodePort call can run (classify_strip_ports)
        only = autofragile.classify_strip_ports(ctx.profile, ctx.ports_extra, ruleset, usable(ctx, "naabu") is not None)
        return autofragile.classify(ctx.run_dir, oui_table, ctx.scope, ruleset, extra_only=only), None, ruleset
    except Exception as exc:  # broad: fail closed: any classify failure makes every open-port address fragile
        # fail closed: the fallback below treats every address with an open port as fragile
        why = f"classification failed: {type(exc).__name__}: {exc}"
    # the whole table, not confirmed_only: a host whose only open port is unconfirmed is still a
    # host nobody judged, and when unsure, a host is fragile
    table = json.loads((ctx.run_dir / "ports.json").read_text())
    if not isinstance(table, dict):
        raise ValueError(f"ports.json is not a mapping of addresses ({why})")
    return {ip: {"signature": CLASSIFY_FAILED, "why": why} for ip, ps in table.items() if ps}, why, None


HV_OFF = "the hypervisor check is off for this site (site.yml hypervisor_read)"


def _hv_kinds(entry) -> list:
    """The read kinds a classify entry's hypervisor signatures name (the check-off record's `kinds`)."""
    return sorted({hvread.HYPERVISOR_SIGNATURES[s]
                   for s in cast(tuple[str, ...], autofragile.recorded_signatures(entry))
                   if s in hvread.HYPERVISOR_SIGNATURES})


def _hand_off(state: RunState, ctx: StageContext, oui_table: dict, stage, read: bool = True) -> str | None:
    """The auto-fragile hand-off after `ports` (module doc): None when the widened scope is in
    place, else why the deep stages may not run (and `ports` is partial). Records the set in
    run.json and `auto_fragile_count` / `auto_fragile_s` (classification seconds) in ports' counts."""
    started = time.monotonic()
    blocked = None
    hv_reads_s = 0.0                         # the read phase's seconds, held here for auto_fragile_s below
    stage.counts = dict(stage.counts or {})      # written below on every path, the failure's too
    hv: dict[str, object] = {"hv_devices": 0, "hv_cleared": 0, "hv_confirmed": 0, "hv_reads_s": 0}
    try:
        cast(Guard, ctx.guard).hold_handoff()    # HYPERVISOR-CHECK-30N: no tool call from here until the widen
        found, why, ruleset = _classified_with(ctx, oui_table)
        if ruleset is not None and state.hypervisor_signatures is None:
            # NEXT 168 R4 Q4: once, from the ruleset classify just judged with, the read on or off; a later try keeps it,
            # a malformed record too (NEXT 283: it reads as not recorded, never rewritten from today's rules)
            state.hypervisor_signatures = hvread.signature_record(ruleset)
        if why is not None:
            _partial(stage, f"{why}: {len(found)} address(es) with an open port are treated as "
                            "fragile")
        classified = dict(found) if why is None else {}    # what the classifier itself said, before the fallbacks
        fallback = set()
        for item in stage.counts.get("auto_fragile_fallback") or []:
            found.setdefault(item["ip"], {"signature": PORTS_FALLBACK, "why": item["reason"]})
            fallback.add(item["ip"])
        recorded = set(state.auto_fragile or {})
        merged = dict(state.auto_fragile or {})            # a recorded set only grows
        for ip, entry in found.items():
            merged.setdefault(ip, entry)
        # the only addresses a read may clear: a classify hit whose every signature is a hypervisor one, never one the
        # ports stage fell back on, never a recorded one (the pen's step 3 MUST); none at all when classify fell back
        readable = {ip for ip, entry in classified.items()
                    if ip not in fallback and ip not in recorded and merged.get(ip) is entry
                    and (sigs := autofragile.recorded_signatures(entry))
                    and all(s in hvread.HYPERVISOR_SIGNATURES for s in sigs)}
        # round 4 A2 (UNKNOWN-ENV-30N): SLP alone also fits printers: such a device stays fragile and is never read
        slp = {ip for ip in readable if hvread.slp_only(autofragile.recorded_signatures(merged[ip]))}
        readable -= slp
        if isinstance(state.hypervisor, dict):              # review a3934e5d N1 + 67338497 NIT-1: on every path, a
            for ip, r in list(state.hypervisor.items()):    # clear recorded by an earlier try is not one now
                if isinstance(r, dict) and r.get("verdict") == "cleared":
                    state.hypervisor[ip] = {**r, "verdict": "kept", "why": "read-once-rerun"}
        if readable and not read:          # review 45a27305 NIT-2: say why there was no read
            hv["hv_skipped"] = "the deep stages were already blocked"
        elif readable and getattr(ctx.guard, "hv_on", False) is not True:   # review 7d987276 M1: off unless turned on
            hv["hv_skipped"] = HV_OFF
            read = False
            if state.hypervisor is None or isinstance(state.hypervisor, dict):   # every candidate kept, never read;
                held = state.hypervisor or {}  # round 5 NIT-3: a later try's new ones too (an slp-only try records)
                state.hypervisor = held | {ip: {"verdict": "kept", "kinds": _hv_kinds(merged[ip]), "why": "check-off",
                                                "device": [ip]} for ip in sorted(readable) if ip not in held}
        elif readable and state.hypervisor is not None:     # T1: one try only, whatever the record says
            hv["hv_skipped"] = "read once already (run.json hypervisor)"
            read = False
        elif readable and "versions" not in state.stages:   # T2: nothing would back a clear up
            hv["hv_skipped"] = "no versions stage in this run to back a clear up"
            read = False
        if readable and read:
            hv_started = time.monotonic()
            try:
                hv |= _hv_reads(state, ctx, readable, set(merged) - readable, merged, stage)
            finally:
                hv_reads_s = round(time.monotonic() - hv_started, 3)
                hv["hv_reads_s"] = hv_reads_s
        if slp and (state.hypervisor is None or isinstance(state.hypervisor, dict)):
            held = state.hypervisor or {}
            state.hypervisor = held | {ip: {"verdict": "kept", "kinds": _hv_kinds(merged[ip]), "why": "slp-only",
                                            "device": [ip]} for ip in sorted(slp) if ip not in held}
        state.auto_fragile = merged
        stage.counts["auto_fragile_count"] = len(merged)
        if readable and read:
            state.save(ctx.run_dir)        # T1: the hypervisor verdicts are on disk before the widen
        _widen(ctx, merged)
    except Exception as exc:  # broad: fail closed: any hand-off failure blocks every probe stage after ports
        reason = f"auto-fragile hand-off failed ({type(exc).__name__}: {exc})"
        _partial(stage, f"{reason}; no probe stage after ports runs (versions, SMB, web, TLS, "
                        "SSH)")
        blocked = f"{reason}{BLOCKED_MARK} the scanner could not judge"
    hv_rows = hv.pop("not_checked", [])          # NEXT 624b: merge the hv reads' "quiet" rows into ports' own
    stage.counts |= hv
    note_not_checked(stage.counts, hv_rows if isinstance(hv_rows, list) else [])
    stage.counts["auto_fragile_s"] = round(max(0.0, time.monotonic() - started - hv_reads_s), 3)
    state.save(ctx.run_dir)
    return blocked


def _tier_build(state: RunState, ctx: StageContext, stage) -> None:
    """NEXT 343 T7a-1 (spec v6 §1.1 MF5, R3-MF-1): right after `_hand_off` returned None with nothing blocked, ask the guard
    for its tier plan once and copy its record into run.json. No build, and an error record (every device leave_alone),
    when ports' counts hold the key of the ports stage's own fallback (any value, the empty list included: that call
    listed no address's OT or medical ports) or any recorded auto-fragile entry is a failed classification. The exclude
    set is that fallback's addresses, so it is empty whenever a build runs: the call passes an empty set. Never
    raises: a tier-code failure is the error record and nothing else changes (I4)."""
    try:
        counts = stage.counts if isinstance(stage.counts, dict) else {}
        if "auto_fragile_fallback" in counts:
            why = "no tier plan: the ports stage fell back on its own listing (auto_fragile_fallback)"
        elif any(isinstance(e, dict) and e.get("signature") == CLASSIFY_FAILED
                 for e in (state.auto_fragile or {}).values()):
            why = "no tier plan: the classification failed"
        elif getattr(ctx.guard, "tier_plan_build", None) is None:
            why = "no tier plan: the guard makes none"
        elif getattr(ctx.guard, "tier_sources", None) is None:      # today's runs until T9: no build, no audit line
            why = "no tier plan: the guard was given no tier sources"
        else:
            why = None
        if why is not None:
            _tier_none(state, ctx, why)
            return
        try:
            cast(Guard, ctx.guard).tier_plan_build(exclude=frozenset())
        except Refused:
            pass                                # audited by the guard; its record says why
        state.fragile_tiers = cast(Guard, ctx.guard).tier_record()
    except Exception as exc:  # broad: fail closed: any tier-code failure is the error record and changes nothing else
        # fail closed: a tier-code failure is the error record and nothing else changes
        state.fragile_tiers = {"error": f"no tier plan: {type(exc).__name__}: {exc}"}
    _tier_save(state, ctx)


def _tier_none(state: RunState, ctx: StageContext, why: str) -> None:
    state.fragile_tiers = {"error": why}
    _tier_save(state, ctx)


def _tier_save(state: RunState, ctx: StageContext) -> None:
    try:
        state.save(ctx.run_dir)
    except (OSError, TypeError, ValueError, RecursionError):
        # fail closed: this record is best effort, never a reason to stop; the next save writes it
        pass


def _hv_reads(state: RunState, ctx: StageContext, readable: set, exclude: set, merged: dict, stage) -> dict:
    """The hypervisor reads of the hand-off (module doc): drops each cleared device's addresses from `merged`, names the
    product on each confirmed one's entries, records run.json `hypervisor` ("reading" for every candidate before the
    first read, the verdicts after), and returns the counts. Never raises: any failure keeps every candidate fragile
    (`hv_error`, each recorded kept). A device is read only when every address of it is in `readable`."""
    counts: dict[str, object] = {"hv_devices": 0, "hv_cleared": 0, "hv_confirmed": 0}
    results: dict = {}
    threads = []
    devices = []
    left_out: dict = {}
    done: dict = {}                         # device ips -> [(ip, port, kind, answer, verdict)]: the results files
    try:
        planned = [d for d in cast(Guard, ctx.guard).hv_plan(exclude=frozenset(exclude))
                   if d.ips and set(d.ips) <= readable]
        # NEXT 624b (§4.5, hand-off hv reads): a quiet device gets no read and stays fragile. An unreadable quiet
        # set counts every device as quiet (fail closed: nothing is read).
        quiet = quiet_snapshot(ctx.guard)
        devices = [d for d in planned if quiet is not None and not (set(d.ips) & quiet)]
        quiet_devices = [d for d in planned if quiet is None or (set(d.ips) & quiet)]
        counts["hv_devices"] = len(devices)
        kinds = {d.ips: sorted({k for _, _, k in d.reads} or {hvread.HYPERVISOR_SIGNATURES[s] for s in d.signatures})
                 for d in planned}
        note_not_checked(counts, [{"item": ip, "why": "quiet"} for d in quiet_devices for ip in d.ips])
        # review a3934e5d N2: a readable candidate the guard's plan left out is recorded too (kept, never read)
        unplanned = sorted(readable - {ip for d in planned for ip in d.ips})
        left_out = {ip: {"verdict": "kept", "kinds": [], "why": "not-planned", "device": [ip]} for ip in unplanned}
        left_out |= {ip: {"verdict": "kept", "kinds": kinds[d.ips], "why": "quiet", "device": list(d.ips)}
                     for d in quiet_devices for ip in d.ips}
        if not devices:
            state.hypervisor = left_out
            return counts
        # T1: every candidate is "reading" in run.json before the first read, and T3 the phase's bound beside it; each
        # address names its device (review a3934e5d M1: the backstop judges a device whole)
        state.hypervisor = {ip: {"verdict": "reading", "kinds": kinds[d.ips], "device": list(d.ips)}
                            for d in devices for ip in d.ips} | left_out
        counts["hv_estimate_s"] = estimates.hv_reads(len(devices), max(len(d.reads) for d in devices), HV_MAX_READS,
                                                     HV_BUDGET_S + HV_GRACE_S)
        stage.counts = dict(stage.counts or {}) | {"hv_estimate_s": counts["hv_estimate_s"]}
        state.save(ctx.run_dir)
        queue = list(devices)
        lock = threading.Lock()
        deadline = time.monotonic() + HV_BUDGET_S

        def worker():
            while True:
                with lock:
                    if not queue or ctx.guard.stopped or time.monotonic() >= deadline:
                        return
                    device = queue.pop(0)
                    got = results.setdefault(device.ips, [])
                    log = done.setdefault(device.ips, [])
                for ip, port, kind in device.reads:     # one after another: never two reads on one device
                    if ctx.guard.stopped or time.monotonic() >= deadline:
                        got.append(None)
                        break
                    try:
                        answer, verdict = ctx.guard.hvread(ip, port, kind)
                        got.append(verdict)
                        log.append((ip, port, kind, answer, verdict))
                    except Exception:  # broad: fail closed: a refusal, a Stop or a bug means no verdict; the device stays fragile
                        got.append(None)
                        break
                    if got[-1].verdict != "cleared":    # confirmed or kept: the device stays, the rest need no read
                        break

        threads = [threading.Thread(target=worker, name="hvread", daemon=True)
                   for _ in range(min(HV_MAX_READS, len(devices)))]
        for t in threads:
            t.start()
        end = deadline + HV_GRACE_S          # review b077071e N1: one end for all the joins
        for t in threads:
            t.join(max(0.0, end - time.monotonic()))
        if any(t.is_alive() for t in threads):
            raise TimeoutError("a hypervisor read did not end in time")
        verdicts, unread_of = {}, {}
        for device in devices:
            got = list(results.get(device.ips, []))
            if not got or None in got:
                verdicts[device.ips] = ("kept", None, "no-verdict" if not got else "read-failed")
                continue
            confirmed = next((v for v in got if v.verdict == "confirmed"), None)
            if confirmed is not None:
                verdicts[device.ips] = ("confirmed", confirmed.product, confirmed.why)
            else:
                combined = hvread.combine(got)
                why = next((v.why for v in got if v.verdict != "cleared"), got[-1].why)
                if combined == "cleared" and set(device.ips) - {ip for ip, _, _ in device.reads}:
                    # review 7d987276 N4 (+ 72b4ecd2 NIT-3: only in place of a clear): an address no read went to (no
                    # read port) cannot be cleared on its sibling's read
                    combined, why = "kept", "unread-address"
                elif combined == "cleared" and (unread := hvread.unread_kinds(device.signatures, device.reads)):
                    # round 5b/5c (security review of ce233025, the pen): a clear stands only when every kind the
                    # device's signatures name was read; a kind never read was never ruled out
                    combined, why = "kept", ("slp-kind" if unread <= hvread.dropped_kinds(device.signatures)
                                             else "kind-unread")
                    unread_of[device.ips] = sorted(unread)      # round 5d: named in its words
                verdicts[device.ips] = (combined, None, why)
        updated = dict(merged)              # only once every verdict is in, and all at once, is the set changed
        record = dict(left_out)
        for ips, (verdict, product, why) in verdicts.items():
            for ip in ips:
                # review 7d987276 M2 + 72b4ecd2 NIT-2: the exact number of requests sent to this address: a read whose
                # request was written (hvwire writes 1); a refused, timed-out or failed connect sent none
                record[ip] = {"verdict": verdict, "kinds": kinds[ips], "why": str(why), "device": list(ips),
                              **({"unread_kinds": unread_of[ips]} if ips in unread_of else {}),
                              "requests": sum(1 for rip, _, _, a, _ in done.get(ips, [])
                                              if rip == ip and type(getattr(a, "writes", 0)) is int
                                              and getattr(a, "writes", 0) > 0)}
                if verdict == "confirmed":
                    record[ip]["product"] = dict(product) if isinstance(product, dict) else product
            if verdict == "cleared":
                counts["hv_cleared"] = cast(int, counts["hv_cleared"]) + 1
                for ip in ips:
                    del updated[ip]
            elif verdict == "confirmed":
                counts["hv_confirmed"] = cast(int, counts["hv_confirmed"]) + 1
                if not isinstance(product, dict):
                    raise TypeError("a confirmed verdict's product is not a mapping")
                for ip in ips:
                    updated[ip] = {**updated[ip], "product": dict(product)}
        _hv_results(ctx.run_dir, devices, verdicts, done)     # a write that fails: fail closed, below
        merged.clear()
        merged.update(updated)
        state.hypervisor = record           # saved before the widen (_hand_off)
    except Exception as exc:  # broad: fail closed: any read-phase failure clears nothing and keeps every candidate fragile
        counts["hv_cleared"] = counts["hv_confirmed"] = 0
        counts["hv_error"] = f"{type(exc).__name__}: {exc}"
        try:
            state.hypervisor = {ip: {"verdict": "kept", "kinds": sorted({k for _, _, k in d.reads}), "why": "read-phase-failed",
                                     "device": list(d.ips)} for d in devices for ip in d.ips} | left_out or state.hypervisor
        except Exception:  # broad: fail closed: an unreadable keep-record changes nothing; the candidates stay fragile
            # fail closed: an entry the keep-record cannot read changes nothing; the candidates stay fragile
            pass
    return counts


def _hv_cap(value):
    """A string kept in a results file, cut to hvread.EVIDENCE_CAP (review caa86a41 N3); other values as they are."""
    return value[:hvread.EVIDENCE_CAP] if isinstance(value, str) else value


def _hv_answer(answer) -> dict:
    """What a results file keeps of the wire answer: never its body (plan v4 §4); strings capped."""
    def header(name):
        return next((str(v) for k, v in getattr(answer, "headers", ()) or () if str(k).lower() == name), None)
    return {"error": getattr(answer, "error", None), "status": getattr(answer, "status", None),
            "reason": _hv_cap(str(getattr(answer, "reason", "") or "")), "server": _hv_cap(header("server")),
            "content_type": _hv_cap(header("content-type")), "bytes_read": getattr(answer, "bytes_read", 0)}


def _hv_write(path: Path, body: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(body, indent=1))
    os.replace(tmp, path)


def _hv_results(run_dir: Path, devices, verdicts: dict, done: dict) -> None:
    """HYPERVISOR-CHECK-30N (plan v4 §4): hypervisor/<ip>.json for every address of every planned device: the device's
    verdict and each read made on that address (port, kind, verdict, why, evidence, product, the answer's status line
    and headers, never its body; strings capped). The folder is owner-only (run.private_mkdir).
    EVIDENCE ONLY (review caa86a41 S1): run.json `hypervisor` decides every verdict; a reader (report, console) takes
    the verdict from there and these files only for the evidence. Raises on any failure, after removing the folder so
    no file can say "cleared" for a device the caller then keeps; an address that is not a canonical IPv4 literal is
    refused before any file is named (N4)."""
    import ipaddress
    import shutil
    for device in devices:
        for ip in device.ips:
            if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
                raise ValueError(f"not an IPv4 literal: {ip!r}")
    folder = run_dir / "hypervisor"
    try:
        private_mkdir(folder, exist_ok=True)
        for device in devices:
            device_verdict = verdicts[device.ips][0]
            for ip in device.ips:
                reads = [{"port": port, "kind": kind, "verdict": v.verdict, "why": str(v.why),
                          "evidence": {k: _hv_cap(x) for k, x in dict(v.evidence or {}).items()},
                          "product": {k: _hv_cap(x) for k, x in dict(v.product or {}).items()},
                          "answer": _hv_answer(a)}
                         for rip, port, kind, a, v in done.get(device.ips, []) if rip == ip]
                _hv_write(folder / f"{ip}.json", {"ip": ip, "device": list(device.ips),
                                                  "device_verdict": device_verdict, "reads": reads})
    except BaseException:
        # fail closed: on any exit (Stop and KeyboardInterrupt included) leave no evidence file that says cleared
        shutil.rmtree(folder, ignore_errors=True)
        raise


def _backstop(state: RunState, ctx: StageContext, stage) -> str | None:
    """HYPERVISOR-CHECK-30N T2 (plan v4 §10 §1): right after `versions`, a device the hand-off cleared stays clear only when
    versions.json holds a record for every one of its addresses, none names a hypervisor marker (hvread.MARKERS,
    anywhere in the record, script names included), and each has an entry for a port the device was read on (review
    a3934e5d S1; an address without that port keeps the device fragile);
    else EVERY address of the device is widened fragile again (HV_BACKSTOP, review a3934e5d M1) before smb, web, tls and
    ssh. A cleared address whose device list cannot be read, or does not agree with its members' lists, or that another
    record's device claims, widens every cleared address. None when that is in place, else why the later probe stages
    may not run (any failure: fail closed)."""
    try:
        record = state.hypervisor
        if not isinstance(record, dict):
            raise TypeError("run.json hypervisor is not a mapping")
        cleared = sorted(ip for ip, r in record.items() if isinstance(r, dict) and r.get("verdict") == "cleared")
        if not cleared:
            return None
        # review e69b9c7b NIT-B: a record that is not cleared yet names a cleared address in its device: lists disagree
        claimed = any(isinstance(r, dict) and r.get("verdict") != "cleared" and isinstance(r.get("device"), list)
                      and set(r["device"]) & set(cleared) for r in record.values())
        try:
            table = json.loads((ctx.run_dir / "versions.json").read_text()) \
                if stage.state in ("done", "partial") else None
        except (OSError, ValueError):
            table = None
        if not isinstance(table, dict):
            table = {}
        def markers(ip):                    # round 5 S2: envoy too for a device read as VMware
            r = record.get(ip)
            return hvread.markers_for(r.get("kinds") if isinstance(r, dict) and isinstance(r.get("kinds"), list) else ())

        def named_or_unbacked(ip):
            got = table.get(ip)
            return not isinstance(got, dict) or any(m in json.dumps(got).lower() for m in markers(ip))

        def holds_port(ip, ports):
            entries = (table.get(ip) or {}).get("ports")
            return isinstance(entries, list) and any(isinstance(e, dict) and e.get("port") in ports for e in entries)

        devices = []
        for ip in cleared:
            r = record[ip]
            device, kinds = r.get("device"), r.get("kinds")
            if (claimed or not isinstance(device, list) or ip not in device or not all(isinstance(x, str) for x in device)
                    or any(not isinstance(record.get(x), dict) or record[x].get("verdict") != "cleared" for x in device)
                    # review 67338497 S-1: every member must name this same device, else the lists do not agree
                    or any(not isinstance(record[x].get("device"), list) or set(record[x]["device"]) != set(device)
                           for x in device)
                    or not isinstance(kinds, list) or not kinds or any(k not in hvread.KIND_PORT for k in kinds)):
                devices = [[x] for x in cleared]           # a record that cannot say its device: every clear is late
                late_all = True
                break
            if sorted(device) not in [sorted(d) for d in devices]:
                devices.append(device)
        else:
            late_all = False
        def named(ip):
            got = table.get(ip)
            return isinstance(got, dict) and any(m in json.dumps(got).lower() for m in markers(ip))

        late, whys = [], {}
        for device in devices:
            ports = {hvread.KIND_PORT[k] for x in device for k in (record[x].get("kinds") or []) if k in hvread.KIND_PORT}
            if late_all or any(named_or_unbacked(x) for x in device) or not all(holds_port(x, ports) for x in device):
                late.extend(device)
                # review 7d987276 M3: "the version scan looked like a hypervisor" only when a marker was really found
                why = "backstop-marker" if any(named(x) for x in device) else "backstop-unbacked"
                whys.update({x: why for x in device})
        late = sorted(set(late))
        stage.counts = dict(stage.counts or {}) | {"hv_backstop": len(late)}
        if late:
            merged = dict(state.auto_fragile or {})
            for ip in late:
                why = "its device's -sV records do not back the clear"
                merged[ip] = {"signature": HV_BACKSTOP, "why": f"versions backstop: {why}"}
                record[ip] = {**record[ip], "verdict": "kept", "why": whys[ip]}
            state.auto_fragile = merged
            state.save(ctx.run_dir)
            _widen(ctx, merged)
        state.save(ctx.run_dir)
        return None
    except Exception as exc:  # broad: fail closed: any backstop failure blocks every later probe stage
        # fail closed: any backstop failure blocks every later probe stage
        state.save(ctx.run_dir)
        # merge of NEXT 277 onto hv5e: the reason carries BLOCKED_MARK, so diff._comparable refuses this run as a baseline
        # (a run partial on this block alone is the hand-off block's shape)
        return f"hypervisor backstop failed ({type(exc).__name__}: {exc}){BLOCKED_MARK} the hypervisor read cleared"


def _partial(stage, reason: str) -> None:
    stage.state = "partial"
    stage.reason = f"{stage.reason}; {reason}" if stage.reason else reason


def failed_scan_stages(state: RunState) -> list[str]:
    """The stages that failed and were not one of the two advisory post stages, in run.json's own
    order: a run that has any is `partial`, because part of the network was never looked at.
    `analyst` and `report` are excluded for the reason this module's own docstring gives — a model
    that is down or a machine without Chrome is a failed stage, never a failed scan."""
    return [name for name, stage in state.stages.items()
            if stage.state in PROBLEM_STATES and name not in POST_STAGES]


def _vulns_stage(state: RunState, ctx: StageContext, oui_table: dict) -> list | None:
    """The local KB lookup between the scan stages and analyse (scanengine.vulns): done, skipped
    (no KB, an empty KB) or failed with a reason, never raised; analyse runs whatever it says.

    NEXT 513: records `actual_s` and the split (`inventory_build_s`, `lookup_s`) so the stage's own
    time is visible, and returns the merged inventory it built (None when the build failed) for
    analyse to reuse instead of building the same list again."""
    stage = state.stages["vulns"]
    basis = None
    try:
        cin = _counts_in("vulns", state, ctx)
        basis = cin.get("basis")
        est = estimate("vulns", cin, ctx.intensity)
    except Exception:  # broad: best effort: an estimate must never stop the vulns stage; None means the lookup runs
        est = None
    extra = {} if est is None else {"estimate_s": est}
    if est is not None and basis:
        extra["estimate_basis"] = basis
    load = _load_counts()       # NEXT 514: the load this local KB lookup started under
    stage.state, stage.started = "running", now_iso()
    # a rerun keeps no older estimate/actual/split/load; the load it starts under is recorded at once
    stage.counts = dict(extra) | load
    state.save(ctx.run_dir)
    devices = None
    build_s = lookup_s = 0.0
    try:
        t_build = _monotonic()
        try:
            devices = samehost.merge(inventory.build(ctx.run_dir, oui_table, ctx.scope,   # NEXT 401: as analyse
                                                     cdn.load(ctx.config_dir / "cdn.yml")))
        finally:
            t_lookup = _monotonic()
            build_s = max(0.0, t_lookup - t_build)
        try:
            res = vulns.run_vulns(ctx.run_dir, devices, ctx.vulnkb)
            stage.state, stage.reason, stage.counts = res.state, res.reason, res.counts
        finally:
            lookup_s = max(0.0, _monotonic() - t_lookup)
    except Exception as exc:  # broad: fail closed: a lookup bug is a failed vulns stage; analyse still runs
        # fail closed: a lookup bug is a failed vulns stage; analyse runs whatever it says
        stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"
    stage.finished = now_iso()
    # NEXT 514: the stage's own result replaced the counts; the load it started under is merged
    # back, as the estimate/actual/split keys are (NEXT 513), so a mid-stage replacement cannot
    # lose the load reading
    counts = dict(stage.counts or {}) | extra | load
    counts["inventory_build_s"] = round(build_s, 3)
    counts["lookup_s"] = round(lookup_s, 3)
    if (actual := _seconds(stage)) is not None:
        counts["actual_s"] = actual
    stage.counts = counts
    state.save(ctx.run_dir)
    return devices


def _scope_now(site) -> str | None:
    """The site's scope files hashed as analyse reads them; None without a site (or its files)."""
    site_dir = getattr(site, "dir", None)
    if site_dir is None:
        return None
    try:
        return scope_sha256(site_dir)
    except (SiteError, OSError):
        return None


def _site_exceptions(site) -> list:
    """The site's exception items, as analyse counts them into `rule-stats.json`. What its file
    complained about is the pages' business — they read the same file with the problems to print
    (`app/rundata.py:147-154`) — so this takes the items and says nothing of the rest: an exception
    annotates a run and can never fail one. No site, no site folder, no `exceptions.yml` and a file
    that is not YAML are all the same nothing, because every site starts without one. No rule-id
    check: nothing here is dropped on an id, and the ids this site can fire are not to hand."""
    site_dir = getattr(site, "dir", None)
    if site_dir is None:
        return []
    items, _problems = site_exceptions.for_site(site_dir)
    return items


def _print_report(ctx: StageContext, now):
    """The engine's own report stage, under the run's print lock like the console and `scan report` (NEXT 108): a print of
    this run already under way is a failed stage saying so (LockHeld, `PRINT_BUSY`), never a second Chrome on one folder."""
    printing = acquire_print(ctx.run_dir)
    try:
        return report.generate(ctx.run_dir, cast(Site | None, ctx.site), now)
    finally:
        printing.release()


def _report_estimate(state: RunState, i) -> int | None:
    """NEXT 168 R7: the report stage's estimate, from the device count analyse recorded (its stage counts, as every other
    estimate reads an upstream stage's counts; review r7 SHOULD-2: no second read of inventory.json, which a FIFO could
    hang outside the Stop check). None without a count. Only for the console's progress: the report is
    never budgeted or skipped for time."""
    stage = state.stages.get("analyse")
    counts = stage.counts if stage is not None and isinstance(stage.counts, dict) else {}
    return estimate("report", {"devices": counts.get("devices")}, i)


def _post_stage(state: RunState, ctx: StageContext, name: str) -> None:
    """One of POST_STAGES: skipped, stopped, done or failed with a reason, never raised."""
    stage = state.stages[name]
    if cast(Guard, ctx.guard).stopped:
        stage.state, stage.reason = "stopped", "run stopped before this stage"
    elif state.stages["analyse"].state != "done":
        stage.state, stage.reason = "skipped", "needs analyse"   # nothing to explain or print
    elif name == "analyst" and not ctx.analyst:
        stage.state, stage.reason = "skipped", "turned off for this run (--no-analyst)"
    elif name == "analyst" and getattr(ctx.site, "analyst", None) is None:
        stage.state, stage.reason = "skipped", "no analyst configured for this site"
    else:
        stage.state, stage.started = "running", now_iso()
        if name == "report":
            try:
                est = _report_estimate(state, ctx.intensity)
            except Exception:  # broad: best effort: an estimate must never stop the print; None means it prints
                est = None
            # review r7 NIT-4: a rerun without an estimate never keeps an older one; NEXT 310: nor an older print's time
            kept = {k: v for k, v in (stage.counts if isinstance(stage.counts, dict) else {}).items()
                    if k not in ("estimate_s", "actual_s")}
            stage.counts = kept if est is None else {**kept, "estimate_s": est}
        state.save(ctx.run_dir)
        now = datetime.now().astimezone()
        # looked up at call time (module attributes), so a test can stand in for the model/printer
        work = (lambda: analyst.run_analyst(ctx.run_dir, cast(Site | None, ctx.site), now)) if name == "analyst" \
            else (lambda: _print_report(ctx, now))
        try:
            result = _until_stopped(work, ctx.guard)
            stage.state = "done"
            if name == "analyst":
                stage.counts = _note_counts(result)
        except Stopped:
            stage.state, stage.reason = "stopped", "stopped by user"
        except (AnalystError, report.ReportError, LockHeld) as exc:
            stage.state, stage.reason = "failed", str(exc)   # its own words: model down, no Chrome
        except Exception as exc:  # broad: fail closed: any post-stage bug is a failed advisory stage; the findings survive
            stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"
        stage.finished = now_iso()
        if name == "report" and (actual := _seconds(stage)) is not None:
            # NEXT 310: the print's own time, as every scan stage records it (done, failed or stopped alike), so the run
            # page says "took"; the appendix's Stage times leave the post stages out (pen 1 Dec: kept so), so over_twice
            # never reads it there, and a print never sees its own time (it is written after the PDF)
            stage.counts = {**(stage.counts if isinstance(stage.counts, dict) else {}), "actual_s": actual}
        if name == "analyst" and stage.state in ("done", "failed"):
            # the analyst page (and its Ask again button) reads this file; the engine
            # never writes `running` here, so a console restart can never mistake a live engine's
            # analyst for one it abandoned (web_analyst.recover_analyst)
            (ctx.run_dir / "analyst.status").write_text(
                "done" if stage.state == "done" else f"failed: {stage.reason}", encoding="utf-8")
    state.save(ctx.run_dir)


def _until_stopped(work, guard):
    """Run `work` in a worker thread and wait for it, but give up the moment Stop is pressed: a
    model call can take minutes and a Stop must not wait for it. The worker is a daemon, so the
    abandoned call dies with the engine, which exits right after a stopped run."""
    box: dict = {}

    def target():
        try:
            box["result"] = work()
        except BaseException as exc:          # fail closed: any worker exit (Stop, KeyboardInterrupt) is handed to the waiting thread, raised there
            box["error"] = exc

    worker = threading.Thread(target=target, name="post-stage", daemon=True)
    worker.start()
    while worker.is_alive():
        worker.join(POLL_S)
        if guard.stopped and worker.is_alive():
            raise Stopped("run was stopped")
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _note_counts(result) -> dict:
    """How many notes the analyst kept (ranked priorities included) and how many it dropped."""
    if not isinstance(result, dict):
        return {}
    kept = sum(len(result.get(k) or []) for k in NOTE_SECTIONS)
    kept += sum(1 for p in result.get("priorities") or [] if p.get("rank") is not None)
    return {"notes": kept, "dropped": len(result.get("dropped") or [])}
