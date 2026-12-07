"""After the stages: inventory -> roles -> findings -> diff, written as JSON in the run folder."""
import json
from datetime import date
from pathlib import Path

from scanengine import coverage as cov
from scanengine import cdn, certs, devicewords, earlier_roles, eol, hvwords, inventory, likely_roles, loginread, rulestats, rules, \
    samehost, seenview, sharedkey, tierfind, vulns, webfind, webkev
from scanengine.diff import baseline_gap, diff, failed_version_hosts, previous_run, versions_left_out
from scanengine.oui import FIX
from scanengine.run import check_schema
from scanengine.scope import Scope


# Without the IEEE table every vendor reads unknown, so a role given by vendor (a camera by its
# maker) cannot be given: said in the findings, never left for the reader to infer.
NO_VENDOR_TABLE = ("IEEE vendor table missing: every vendor reads unknown and roles given by vendor "
                   "(e.g. cameras by maker) were not assigned; run " + FIX + " and rebuild")
# what the same gap costs a scan (Z0: the fragile check needs vendors for on-link hosts, and fails
# closed without them), for the doctor's line before a run (Z0 final review S3)
NO_VENDOR_TABLE_RUN = ("IEEE vendor table missing: if any host is on the local network the fragile "
                       "check cannot run, so every live host with an open port is treated as fragile "
                       "and gets no version, web, TLS, SMB or SSH probe; run " + FIX + " before "
                       "the scan")


def _run_record(run_dir: Path) -> dict:
    """run.json as written, or {}: the fleet finding needs only its start and scope hash."""
    try:
        raw = json.loads((run_dir / "run.json").read_text())
        if isinstance(raw, dict):
            check_schema(raw, run_dir / "run.json")    # a newer major reads as unreadable (SCH1)
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _with_fleet(findings: list[dict], run_dir: Path, devices: list[dict], scope: Scope,
                cfg: cov.CoverageConfig, scope_now: str | None) -> list[dict]:
    """[SECURITY REVIEW] The per-host findings plus the fleet-coverage ones, worst first (stable).
    `scope` is the one this analyse was given: the engagement-narrowed scope for a live run and,
    since rebuild narrows by run.json's ranges too, for its rebuild. `scope_now` is the scope
    files' hash as they are read for this classification; None (a caller that cannot say) falls
    back to the approval's hash, as before."""
    run = _run_record(run_dir)
    sha = run.get("scope_sha256")
    approved = sha if isinstance(sha, str) else None
    extra = cov.fleet_findings(inventory.fleet(run_dir, devices), scope, cfg,
                               reference=cov.run_epoch(run.get("started")),
                               scope_sha256=scope_now if scope_now is not None else approved,
                               approved_sha256=approved)
    return sorted(findings + extra, key=lambda f: rules.SEVERITIES.index(f["severity"]))


def _devices_and_rules(run_dir: Path, config_dir: Path, scope: Scope, devices, site_rules: Path | None):
    """Built+merged devices -> roles -> likely labels -> earlier-identification -> display words.
    Returns (devices, ruleset, likely_errors, run.json record)."""
    vulns.attach(devices, vulns.load_vulns(run_dir))   # the vulns step's rows, for vuln_* rules
    ruleset = rules.load_layers(config_dir / "rules.yml", site_rules)
    rules.assign_roles(devices, ruleset.roles)
    # NEXT 270: a label for a device no role rule named (role_likely); `role` is untouched, so nothing below reads it
    likely, likely_errors = likely_roles.load(config_dir / "likely-roles.yml")
    # NEXT 275 (ruling B in the record): no maker-only label without the ports hand-off's fragile judgement in run.json (a
    # Stop in ports, a hand-off that raised, an import, a run from before Z0.2); {} for an unreadable run.json closes it too
    # NEXT 300: the same record's auto_fragile map lets a rule's fragile_ok agree with the scanner's own fragile reason
    record = _run_record(run_dir)
    likely_roles.assign(devices, likely, judged=likely_roles.fragile_judged(record), auto_fragile=record.get("auto_fragile"),
                        site_fragile=scope.fragile)      # the site's own list only (Scope.fragile; the auto set is apart)
    # NEXT 302: a device still unknown that an earlier scan of this site identified (MAC match) gets that identification back as a
    # label (role_likely, rule earlier:<role>); a port-hint guess of this run stays; `role` is untouched, as above
    before = [(d, d.get("role_likely")) for d in devices]
    try:
        earlier_roles.assign(devices, run_dir, port_hint_rules=earlier_roles.port_hint_ids(likely))
    except Exception:                                    # review abffe205 M2: the lookback never fails analyse; every label as before it; broad: the lookback never fails analyse
        for d, lk in before:
            d.pop("role_likely", None)
            if lk is not None:
                d["role_likely"] = lk
    # NEXT 395/406/408 (report/UI batch): display words only (gateway, brand, no-management reason); role, vendor and the
    # fragile marks are never written there, and a failure leaves every device as it was
    before = [(d, {k: d.get(k) for k in ("role_likely", "gateway", "brand")}) for d in devices]
    try:
        devicewords.apply(devices, record)
    except Exception:  # broad: display words only: a failure leaves every device as it was
        for d, kept in before:
            for k, v in kept.items():
                d.pop(k, None)
                if v is not None:
                    d[k] = v
    # NEXT 495c (spec §9.2): the listener's hint as `device["seen"] = {class, rule}`, a display label only, in a step
    # after devicewords. Only an unknown device with no likely role takes one, and only from listen.json through
    # seenview (the one analyse loader). Nothing else is written: role, role_likely, names and hosts.json are untouched,
    # and findings.json is identical with and without the file. A failure strips the key rather than fail analyse.
    try:
        seenview.attach(devices, seenview.load(run_dir))
    except Exception:  # noqa: BLE001  # broad: hints are display only; a failure leaves every device as it was
        for d in devices:
            if isinstance(d, dict):
                d.pop("seen", None)
    return devices, ruleset, likely_errors, record


def _findings_pipeline(devices, ruleset, run_dir: Path, scope: Scope,
                       cfg: cov.CoverageConfig, scope_sha256: str | None, record: dict):
    """Fleet + rule findings, then each check's findings/notes, worst first. analyse's middle, unchanged."""
    findings = _with_fleet(rules.evaluate(devices, ruleset.rules), run_dir, devices, scope, cfg, scope_sha256)
    # HYPERVISOR-CHECK-30N 5d: the 427-on-ESXi action's known-exploited clause, from the vulns step's KEV record
    kb = vulns.load_kb_as_of(run_dir)
    findings = hvwords.apply_slp_kev(findings, kb)
    # NEXT 354: a web-check hit for a CVE the KB lists as known-exploited; no KEV list: no finding, one "not done" warning
    findings, web_kev_notes = webkev.apply(findings, devices, run_dir, kb)
    # NEXT 402: every other non-info web-check match is a finding at the check's own severity (no raw value kept)
    findings = webfind.apply(findings, devices, run_dir)
    # NEXT 353: certificate findings from the https rows httpx already read (no probe); the dates are read against the run's start
    findings, cert_notes = certs.apply(findings, devices, record.get("started"))
    # NEXT 403: software past its vendor's end of life, from the pinned table and the versions already recorded (no probe)
    try:
        findings = eol.apply(findings, devices, run_dir, record.get("started"))
        eol_notes = []
    except Exception as exc:                              # review r0 M1: any failure says the check was not done, analyse goes on; broad: the EOL check is named not done; analyse goes on
        eol_notes = [f"end-of-life check not done: {type(exc).__name__}"]
    # NEXT 409 (CAM-DEFLOGIN-1N): a vendor default login that opened the device's own page, from the
    # login stage's login.json; its not-checked words join the warnings, like the end-of-life notes
    try:
        findings, login_notes = loginread.apply(findings, devices, run_dir)
    except Exception as exc:                              # same rule as eol: says not done, analyse goes on; broad: the default-login check is named not done; analyse goes on
        login_notes = [f"default-login check not done: {type(exc).__name__}"]
    # NEXT 417: a shared SSH host key on 3+ devices, or on 2 with different names; after 401's merge
    try:
        findings = sharedkey.apply(findings, devices)
        sharedkey_notes = []
    except Exception as exc:                          # same rule as eol and loginread: says not done, analyse goes on; broad: the shared-key check is named not done; analyse goes on
        sharedkey_notes = [f"shared host key check not done: {type(exc).__name__}"]
    # NEXT 343 T10: findings from the light reads of tiered devices (run.json `fragile`); a run with none changes nothing, any failure
    # leaves the findings as they were and says so
    try:
        findings, cert_notes = tierfind.apply(findings, devices, record, cert_notes, record.get("started"))
        tier_notes = []
    except Exception as exc:                          # same rule as eol and loginread: says not done, analyse goes on; broad: the tier-read check is named not done; analyse goes on
        tier_notes = [f"tier-read findings not done: {type(exc).__name__}"]
    findings = sorted(findings, key=lambda f: rules.SEVERITIES.index(f["severity"]))
    return findings, web_kev_notes, eol_notes, login_notes, sharedkey_notes, tier_notes, cert_notes


def analyse(run_dir: Path, config_dir: Path, scope: Scope, oui_table: dict,
            target_range: str, profile: str, site_rules: Path | None = None,
            coverage: cov.CoverageConfig | None = None, scope_sha256: str | None = None,
            exceptions=None, today: date | None = None, devices: list[dict] | None = None) -> dict:
    """site_rules: a site's rules.yml, layered over config/rules.yml (spec §8b); None = default.
    coverage: the site's `coverage:` config for the fleet finding; None = the product defaults.
    scope_sha256: the site's scope files hashed now (site.scope_sha256), recorded with the fleet
    findings and compared with run.json's approval hash.
    exceptions: the site's loaded exception items (`scanengine/exceptions`), counted into
    rule-stats.json and nothing else — an exception annotates, never rewrites a finding; None = the
    site has none. today: the date those items are counted as of; None = today.
    devices: NEXT 513, the vulns step's already-built merged inventory (pipeline); None = build it
    here as every other caller does. Reusing it avoids a second inventory build in one run."""
    # the table is kept, not inlined: its `errors` say which cdn.yml entries were refused, and a
    # refusal the reader never sees reads as a clean table
    cdn_table = cdn.load(config_dir / "cdn.yml")
    # NEXT 401: one machine on two addresses (the same SSH host keys) is one device in what a reader counts; after build,
    # never in it (the fragile marks and the guard's plan read build as before)
    if devices is None:
        devices = samehost.merge(inventory.build(run_dir, oui_table, scope, cdn_table))
    devices, ruleset, likely_errors, record = _devices_and_rules(
        run_dir, config_dir, scope, devices, site_rules)
    findings, web_kev_notes, eol_notes, login_notes, sharedkey_notes, tier_notes, cert_notes = _findings_pipeline(
        devices, ruleset, run_dir, scope, coverage or cov.CoverageConfig(), scope_sha256, record)
    (run_dir / "inventory.json").write_text(json.dumps(devices, indent=1))
    (run_dir / "findings.json").write_text(json.dumps(
        {"findings": findings, "rule_errors": ruleset.errors, "cdn_errors": cdn_table.errors,
         "warnings": ([] if oui_table else [NO_VENDOR_TABLE]) + web_kev_notes + eol_notes + login_notes + sharedkey_notes + tier_notes,
         **({"cert_notes": cert_notes} if cert_notes is not None else {}),
         # NEXT 270: entries config/likely-roles.yml refused, only when there are some (a refused entry guesses nothing)
         **({"likely_role_errors": likely_errors} if likely_errors else {})}, indent=1))
    # the run's per-rule counts, written beside the findings and the inventory they were counted from
    # (spec §8d :483-485): counts only, so this is the artefact an export can carry out of the folder.
    rulestats.write(run_dir, rulestats.count(
        findings, devices, exceptions, today or date.today(),
        site=str(_run_record(run_dir).get("site") or ""), run_id=run_dir.name))
    prev = previous_run(run_dir, target_range, profile)
    result = {"previous": prev.name if prev else None}
    if prev is None and (why := baseline_gap(run_dir, target_range, profile)):
        result["previous_why"] = why      # an earlier run exists but is no baseline: the analyst gap and the report say why
    if prev:
        result |= diff(json.loads((prev / "inventory.json").read_text()), devices,
                       failed_version_hosts(prev), baseline_left_out=versions_left_out(prev))
    (run_dir / "diff.json").write_text(json.dumps(result, indent=1))
    return {"devices": len(devices), "addresses": sum(len(d["ips"]) for d in devices),
            "findings": len(findings), "rule_errors": len(ruleset.errors),
            "cdn_errors": len(cdn_table.errors)}
