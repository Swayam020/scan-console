"""The report context (M4 Task 2): every figure the report will show, computed from the run files.

`scanengine/report.build_context` reads one finished run folder — `run.json`, `inventory.json`,
`findings.json` and, when this run wrote them, `diff.json` and `wazuh.json` — and returns the
context the template will be filled from. Nothing here is typed in: the KPIs, the summary
sentences, the service counts and the appendices are all counted from the planted files.

The data is planted the way `scanengine.analyse` writes it, on RFC 5737 addresses: an inventory as
a list of device records, findings as `{"findings": [...], "rule_errors": [...]}`, `diff.json` as
the analyse stage's result and `wazuh.json` as the wazuh stage's summary. Three devices, four
addresses, three findings (one critical, one high, one info), a diff against an earlier run and two
alert groups — enough for every key in the context to have a value worth asserting.

What a run may be missing is the other half of the test: no `wazuh.json` (an M1 run), devices whose
agent state was never looked up, a first run with nothing to compare against, an old `run.json`
with no tool versions. Each of those reads as an explicit "not checked"/"not recorded" statement,
never as a zero and never as a crash; a folder with no `run.json` or no analysis at all is refused.

Section 7 also carries this site's retention policy (M7b Task 12): `method.retention` is the one
data-handling sentence built from the site's `retention:` block — its own numbers, the keep rules,
and no client name, address or run data in it — and None for a run that recorded no site, which the
page then says it cannot answer.

Section 7 also repeats what the pre-run doctor found (M7 Task 10): `method.pre_run_gaps` is
run.json's own list, verbatim, and a run written before that key existed is a third answer beside a
host with gaps and a host with none. Gap **names** only — the environment descriptor's real
addresses and distro stay out of the deliverable (E3), so a site with an `env.json` of its own adds
nothing to section 7.

Section 2 also carries what the SITE has accepted (M7 Task 14): `accepted_count` is how many
findings every device of which the site has excepted for a date, and `exception_problems` what this
site's `exceptions.yml` complained about (`scanengine/exceptions.py`). Both are read behind the same
`site` guard every other site fact uses — a run with no site has no site file to read, and it builds
— and neither moves a figure: an exception annotates, so the KPIs, the finding list, the summary
sentences and the rule errors are what they are for a run whose site wrote nothing at all. Every
date below is fixed against `NOW`, the `now` the context is built with, never against the machine's
clock.
"""
import json
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from scanengine.exceptions import EXCEPTIONS_FILE
from scanengine.site import REPORT_TEXT_DEFAULTS
from scanengine.report import ReportError, build_context, no_paths
from scanengine import hvwords
from scanengine.run import RunState, StageState
from scanengine.site import load_site

SITE = "lab"
ORG = "Lab Org"
FOOTER = "Lab Org · SOC"
EID = "2026-11-lab"
RUN_ID = "20261112_140000"
RANGE = "192.0.2.0/29"
PROFILE = "standard"
SCANNER = "192.0.2.6"
STARTED = "2026-11-12T14:50:00+05:30"
FINISHED = "2026-11-12T15:30:00+05:30"
NOW = datetime(2026, 11, 13, 9, 0, tzinfo=timezone.utc)      # 14:30 in the site's own zone
JUNK = "{ not json"                                          # a half-written run file
TOOL_VERSIONS = {"nmap": {"path": "/usr/bin/nmap", "version": "7.95", "privileged": False}}

SCOPE_FILES = {"scope.allow": "# Addresses this site may be scanned.\n192.0.2.0/29\n",
               "scope.deny": "\n# Never scanned, deny beats allow.\n192.0.2.1/32\n",
               "scope.fragile": "# Fragile devices: discovery and port listing only.\n"
                                "192.0.2.7/32\n"}


# The site these reports are built for names a SIEM, because every fixture here plants a
# `wazuh.json` beside its run: a site with `siem: {type: none}` has no register to have read, and a
# report built for one says so instead of showing the agent section (see the report's section 4).
SIEM = {"type": "wazuh", "host": "192.0.2.5", "credential_file": "~/wazuh-credential"}
NO_SIEM = {"type": "none"}

# Section 7's one data-handling paragraph (M7b Task 12), pinned as a whole sentence: a report is the
# client's deliverable, so what it says about retention is a fact to hold the code to — this site's
# own `retention:` numbers, the keep rules, and nothing else. `record_days: null` is the product
# policy for records (kept until a person purges them), so both lines spell it "until purged".
RETENTION_BLOCK = {"raw_days": 30, "derived_days": 180, "record_days": None, "keep_last": 2}
RETENTION_LINE = ("Data handling: raw tool output for this run is kept 30 days, derived 180 days, "
                  "records until purged; the newest 2 complete runs per profile, baselines, carried "
                  "sources and held runs are never purged; this site's audit log is never purged. "
                  "Retention classes, keep rules and scan purge are roadmap §5.")
# The same sentence for the site these fixtures write, whose site.yml says nothing about retention
# and so wears the product policy (scanengine/site.py:151): 90, 365, records forever, last 3.
DEFAULT_RETENTION_LINE = ("Data handling: raw tool output for this run is kept 90 days, derived "
                          "365 days, records until purged; the newest 3 complete runs per profile, "
                          "baselines, carried sources and held runs are never purged; this site's "
                          "audit log is never purged. Retention classes, keep rules and scan purge "
                          "are roadmap §5.")

# What a run stores as `pre_run_gaps` (M7 Task 9, `scanengine/doctor.gap_lines`): one detail per
# check the run did not block on, the one it was started past first. The doctor's own wording, and
# no address, host name or distro in any of them — a gap is a name, never a measured value.
GAPS = ["started despite: environment descriptor is 40 h old",
        "no templates at ~/nuclei-templates: no web finding from a template",
        "no raw sockets: SYN and UDP fall back"]
# Section 7's three answers about this host (M7 Task 10), pinned whole: gaps, no gaps, and a run
# written before anyone checked, which may not read as a host that passed. The gaps and the line that
# says where their fixes are are two sentences and two constants, because the second one names this
# site and a report written for a run with no site recorded cannot name it (`meta.site` is None).
# r7d (safety review ab12f846 SHOULD-1, pen 1 Dec): the doctor's own lines can name host paths ("no templates at <path>"), so the
# LAN-served main report counts them and the loopback annex's Appendix J names each one (GAP_ANNEX)
GAP_SENTENCE = (f"Before the run, the check of the scanning computer found {len(GAPS)} gaps; Appendix J of the technical annex "
                "lists them,")
GAP_FIX = "and scan doctor --site lab prints the fix for each."
GAP_FIX_NO_SITE = "and scan doctor --site SITE prints the fix for each."
# NEXT 393 r2: the annex prints each gap through no_paths (the templates gap names no tree on the scanner)
GAP_ANNEX = "Pre-run check of the scanning computer: " + "; ".join(no_paths(g) for g in GAPS) + "."
NO_GAP_SENTENCE = "This host passed its pre-run check with no gaps."
NO_CHECK_SENTENCE = ("This run recorded no pre-run host check, so this report cannot say what the "
                     "host lacked.")
# One site descriptor (`sites/<site>/env.json`), planted so a test can prove section 7 never reads
# it: what is in it is this host's real address and its distro, and E3 keeps both out of the
# deliverable — a run folder is treated as sensitive (spec §12) and §7 has no reader for a value.
DESC_ADDRESS = "198.51.100.77"
DESCRIPTOR = {"version": 1, "site": SITE, "detected_at": "2026-11-12T13:00:00+05:30",
              "operator": "operator",
              "facts": {
                  "interfaces": {"value": {"addresses": [{"iface": "eth0", "addr": DESC_ADDRESS,
                                                          "prefix": "198.51.100.64/26"}],
                                           "on_target_subnet": False},
                                 "source": "probe:ip -4 -o addr show"},
                  "os": {"value": {"id": "labos", "version_id": "12.3",
                                   "pretty_name": "Lab OS 12.3 LTS"},
                         "source": "file:/etc/os-release"}}}


def plant_descriptor(site_dir: Path) -> Path:
    """The site's own `env.json`, as `scanengine.environment.write` leaves it."""
    path = site_dir / "env.json"
    path.write_text(json.dumps(DESCRIPTOR), encoding="utf-8")
    return path


def make_site(root: Path, *, org: str = ORG, footer: str = FOOTER, tz: str = "Asia/Kolkata",
              name: str = SITE, siem: dict = SIEM, retention: dict | None = None) -> Path:
    """Write a minimal valid site folder under root, with the `siem:` block and the `retention:`
    block the test is about; return the site dir. No `retention:` is the product policy."""
    d = root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": org, "timezone": tz, "siem": siem,
           "nuclei_templates": "~/nuclei-templates", "report": {"org": org, "footer": footer}}
    if retention is not None:
        cfg["retention"] = retention
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def port(n, proto="tcp", service="", product=""):
    return {"port": n, "proto": proto, "service": service, "product": product}


def device(ip, ips=None, *, macs=(), vendor="", netbios=None, role="unknown", ports=(),
           smb=None, agent=None, checked=True, web=(), fragile=False) -> dict:
    """One device record as `scanengine.inventory.build` writes it; `ip` is the address the device
    is named by, so a two-NIC host carries its other address in `ips`."""
    return {"id": ip, "ips": list(ips or [ip]), "macs": list(macs), "vendor": vendor,
            "names": {"netbios": netbios, "rdp": None, "tls": []}, "ports": list(ports),
            "smb_signing": smb, "wazuh": agent, "wazuh_checked": checked, "web": list(web),
            "fragile": fragile, "role": role, "evidence": []}


AGENTED = device("192.0.2.5", ["192.0.2.5", "192.0.2.6"], macs=["aa:00:00:00:00:01"],
                 vendor="Apple, Inc.", netbios="FILE01", role="server",
                 ports=[port(22, service="ssh", product="OpenSSH 8.9"),
                        port(445, service="smb", product="Samba smbd 4.16"),
                        port(8000, service="http-alt")],
                 smb="not-required", agent={"id": "3", "name": "file01.lab", "os": "Linux"},
                 web=["apache-verify"])
CAMERA = device("192.0.2.7", macs=["aa:00:00:00:00:02"], vendor="Canon", netbios="CAM01",
                role="camera", ports=[port(80, service="http")], web=["tech-detect"],
                fragile=True)
WORKSTATION = device("192.0.2.9", macs=["aa:00:00:00:00:03"], netbios="ADMIN",
                     role="workstation",
                     ports=[port(22, service="ssh", product="OpenSSH 9.6"),
                            port(3389, service="ms-wbt-server", product="xrdp")])
DEVICES = [AGENTED, CAMERA, WORKSTATION]

# The shape `scanengine.rules.evaluate` writes, worst first, one hit per affected device.
F_SMB = {"rule": "smb-unsigned", "severity": "critical", "title": "SMB signing not required",
         "action": "Require SMB signing on every file server.",
         "devices": [{"id": "192.0.2.5", "name": "FILE01"}]}
F_AGENT = {"rule": "no-agent", "severity": "high", "title": "No Wazuh agent",
           "action": "Enrol the host with the Wazuh manager.",
           "devices": [{"id": "192.0.2.7", "name": "CAM01"}, {"id": "192.0.2.9", "name": "ADMIN"}]}
F_WEB = {"rule": "web-panel", "severity": "info", "title": "Web panel exposed",
         "action": "Confirm the panel should face the LAN.",
         "devices": [{"id": "192.0.2.7", "name": "CAM01"}]}
FINDINGS = [F_SMB, F_AGENT, F_WEB]
RULE_ERRORS = ["rules[3] (typo-rule): missing title"]
DIFF = {"previous": "20261110_100000", "new": ["192.0.2.9"], "gone": ["192.0.2.4"],
        "changes": [{"device": "192.0.2.5", "opened": [8000], "closed": [80], "versions": []}],
        "agents": {"before": 1, "after": 1}}
ALERTS = [{"rule": "2501", "level": 3, "description": "Scanned ports", "agent": "CAM01",
           "count": 5},
          {"rule": "2501", "level": 3, "description": "Scanned ports", "agent": "ADMIN",
           "count": 2}]
WAZUH = {"agents_total": 3, "agents_active": 1, "since_utc": "2026-11-12T09:20:00",
         "scanner_ip": SCANNER, "alerts_from_scan": 7, "alerts": ALERTS}
FULL = {"inventory.json": DEVICES,
        "findings.json": {"findings": FINDINGS, "rule_errors": RULE_ERRORS},
        "diff.json": DIFF, "wazuh.json": WAZUH}

STAGES = {"discover": StageState(state="done", counts={"hosts": 4}),
          "ports": StageState(state="done", counts={"open": 6}),
          "versions": StageState(state="done"),
          "web": StageState(state="skipped", reason="site has no nuclei templates"),
          "wazuh": StageState(state="done",
                              counts={"agents_active": 1, "alerts_from_scan": 7}),
          "analyse": StageState(state="done",
                                counts={"devices": 3, "findings": 3, "rule_errors": 1})}


def run_files(over: dict) -> dict:
    """The standard artefacts with these replaced; a None value drops the file, which is how a run
    that never wrote one looks on disk."""
    return {k: v for k, v in {**FULL, **over}.items() if v is not None}


def plant(tmp_path: Path, *, site_name: str = SITE, engagement: str | None = EID,
          tools: dict | None = TOOL_VERSIONS, artefacts: dict | None = None,
          state: str = "done", stages: dict | None = None,
          gaps: list | None = None, listen: dict | None = None) -> Path:
    """One finished run folder as the engine leaves it: run.json, then every artefact named.
    `gaps` is what the doctor left in run.json; None is a host it found nothing to say about.
    `listen` is run.json's short listener summary (schema 1.8); None is a run without one."""
    run_dir = tmp_path / "runs" / (site_name or "no-site") / RUN_ID
    run_dir.mkdir(parents=True)
    RunState(id=RUN_ID, range=RANGE, profile=PROFILE, started=STARTED, scanner_ip=SCANNER,
             privileged=True, stages=STAGES if stages is None else stages, state=state,
             finished=FINISHED, site=site_name,
             engagement=engagement, tools=tools or {},
             pre_run_gaps=list(gaps or []), listen=listen).save(run_dir)
    for name, value in (FULL if artefacts is None else artefacts).items():
        (run_dir / name).write_text(json.dumps(value), encoding="utf-8")
    return run_dir


def unrecord_gaps(run_dir: Path) -> Path:
    """Rewrite a planted run.json as one written before M7: the key was never in it at all.
    `RunState.load` defaults an absent key to [] (scanengine/run.py:70-75, pinned by
    tests/test_run.py:108-118), so only the file on disk still says nobody checked this host."""
    raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    raw.pop("pre_run_gaps")
    (run_dir / "run.json").write_text(json.dumps(raw), encoding="utf-8")
    return run_dir


def checked_vulns(ctx: dict) -> dict:
    from scanengine.area_words import CHECKED
    """NEXT 168 r7d: a test that puts its own `ctx["vulns"]` (a done lookup) in a context built from a run with no vulns step also
    moves page 2's vulns row to "checked", as a run whose vulns step ran to the end has it: page 4 shows results only when page 2
    says the area was checked (report-main.html `v_shown`)."""
    for bucket in ("partly", "recorded", "not_checked"):
        for row in [r for r in ctx["areas"][bucket] if r["key"] == "vulns"]:
            ctx["areas"][bucket].remove(row)
            ctx["areas"]["checked"].append({**row, "word": CHECKED, "why": None})
    return ctx


def build_ctx(tmp_path: Path, site, over: dict | None = None, **run) -> dict:
    """The context of the standard run, planted with these artefacts and run.json fields."""
    return build_context(plant(tmp_path, artefacts=run_files(over or {}), **run), site, NOW)


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


# --- the whole run, every key -------------------------------------------------------------------

def test_the_context_holds_exactly_the_keys_the_template_asks_for(tmp_path, site):
    """`accepted_count` and `exception_problems` (M7 Task 14) are the report's two new answers, and
    they are the template's too: a key nothing renders is a figure nobody reads."""
    ctx = build_ctx(tmp_path, site)
    assert set(ctx) == {"meta", "kpis", "summary_points", "findings", "rule_errors", "warnings", "likely_role_errors", "likely_table_unread", "services", "changes_gap",
                        "coverage", "changes", "actions", "method", "appendix_inventory",
                        "appendix_versions", "appendix_web", "appendix_web_services", "appendix_certs", "appendix_smb", "appendix_tls_ssh",
                        "analyst", "fleet", "web_carry", "vulns", "accepted_count",
                        "exception_problems", "scan_gaps", "versions_step",   # NEXT 230 (270's N1 note: the console only)
                        # the main report v2's blocks (NEXT 168 step 3), rendered by report-main.html
                        "areas", "plan", "network", "glance",
                        "versions_not_exact",                                 # NEXT 168 R3: page 5's FIX 2 count
                        "ai_cited",                                           # NEXT 168 R6: the cited AI slots
                        "kev_first",                                         # NEXT 465: KEV-first block
                        "feed_ages",                                         # NEXT 439: cover feed ages
                        "fragile_counts",                                    # NEXT 509: one definition per fragile count
                        "unknown_reasons",                                   # NEXT 496: fixed reason per unknown device
                        "unknown_reason_counts",                              # NEXT 496: per-reason counts
                        "seen_only"}                                         # NEXT 495c: heard only by listening


def test_meta_describes_the_run_in_the_site_timezone(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["meta"] == {
        "org": ORG, "footer": FOOTER, "title": "Internal Network Scan", "site": SITE,
        "run_id": RUN_ID, "range": RANGE, "profile": PROFILE, "engagement": EID,
        "authorised": None, "scanner_ip": SCANNER,
        "started": "2026-11-12 14:50 IST", "finished": "2026-11-12 15:30 IST",
        "generated": "2026-11-13 14:30 IST",       # NOW, shown in the site's zone
        "privileged": True,
        # a themed cover's words: site.yml report.* or the neutral defaults
        "marking": REPORT_TEXT_DEFAULTS["marking"],
        "cover_kicker": REPORT_TEXT_DEFAULTS["cover_kicker"],
        "cover_note": REPORT_TEXT_DEFAULTS["cover_note"],
        "state": "done", "failed_stages": [], "left_out_stages": []}


def test_a_partial_run_names_its_failed_stages_for_the_cover(tmp_path, site):
    """Audit item 1: a run whose discover failed is `partial`, and the cover has to say so rather
    than print a clean report over a run that scanned almost nothing."""
    stages = dict(STAGES, discover=StageState(state="failed", reason="nmap exited 2"))
    run_dir = plant(tmp_path, artefacts=run_files({}), state="partial", stages=stages)
    meta = build_context(run_dir, site, NOW)["meta"]
    assert meta["state"] == "partial"
    assert meta["failed_stages"] == ["discover"]


def test_a_failed_advisory_post_stage_is_not_a_failed_scan_on_the_cover(tmp_path, site):
    """pipeline's rule again: a model that is down fails its own stage, it does not make the run
    partial, and the cover must not list the analyst as a stage that failed to scan."""
    stages = dict(STAGES, analyst=StageState(state="failed", reason="the model is down"))
    run_dir = plant(tmp_path, artefacts=run_files({}), state="done", stages=stages)
    meta = build_context(run_dir, site, NOW)["meta"]
    assert meta["state"] == "done"
    assert meta["failed_stages"] == []


def test_a_corrupt_analyst_file_says_the_output_is_unreadable(tmp_path, site):
    """Audit item 10: analyst.json truncated mid-write used to print "the analyst stage was done",
    which reads as "the analyst had nothing to say"."""
    stages = dict(STAGES, analyst=StageState(state="done"))
    run_dir = plant(tmp_path, artefacts=run_files({}), stages=stages)
    (run_dir / "analyst.json").write_text('{"summary": [{"text"', encoding="utf-8")   # truncated
    ctx = build_context(run_dir, site, NOW)
    assert ctx["analyst"] is None
    assert ctx["method"]["analyst"]["included"] is False
    assert ctx["method"]["analyst"]["why_not"].startswith("analyst output unreadable")
    assert "analyst.json" in ctx["method"]["analyst"]["why_not"]


def test_kpis_are_counted_from_the_run_files(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["kpis"] == {
        "devices": 3, "addresses": 4,             # the two-NIC host: one device, two addresses
        # M7 Task 17: the devices with no role, a count the devices tile's caption carries; every
        # host in this inventory was labelled, so it is nought and not absent.
        "unknown_role": 0,
        "agents": {"checked": True, "devices": 1, "addresses": 2, "not_reporting": 0, "status_unknown": 0},
        "findings_by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 1},
        "high_or_critical": 2, "alerts_from_scan": 7,
        # B9 items 1-3 (pen 29 Nov): the camera is fragile, so every count says what it covers
        "probed": 2, "fragile": 1, "partly_fragile": 0, "partly_left": 0, "partly": [],   # NEXT 229: a device with only some fragile addresses
        "scope_note": "1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, SMB, "
                      "web, TLS or SSH",
        # NEXT 581 (SF7): page 2's per-device partly clause(s); None when no device is partly fragile
        "partly_note": None}


def test_the_summary_lists_worst_findings_then_coverage_then_alerts(tmp_path, site):
    """A device list the point can name in full is not a truncated list, so it has no ellipsis."""
    ctx = build_ctx(tmp_path, site)
    assert ctx["summary_points"] == [
        "SMB signing not required: 1 device (FILE01)",
        "No Wazuh agent: 2 devices (CAM01, ADMIN)",
        "2 open problems: 1 critical, 1 high, 0 medium, 0 low.",
        "These counts leave out what was not probed. 1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, SMB, web, TLS or SSH",   # B9 items 1-3
        "1 of 3 devices run an active SIEM agent",
        "The SIEM raised 7 alerts about the scan"]


def test_findings_carry_every_affected_device_with_its_addresses(tmp_path, site):
    """Every device also carries its own `accepted` answer (M7 Task 14), and this site has written no
    `exceptions.yml` at all, so every one of them is None: the shape of an annotated finding and of
    one nobody has excepted is the same shape."""
    ctx = build_ctx(tmp_path, site)
    assert ctx["findings"] == [
        dict(F_SMB, accepted=None,
             devices=[{"id": "192.0.2.5", "name": "FILE01", "ips": ["192.0.2.5", "192.0.2.6"],
                       "accepted": None}]),
        dict(F_AGENT, accepted=None,
             devices=[{"id": "192.0.2.7", "name": "CAM01", "ips": ["192.0.2.7"], "accepted": None},
                      {"id": "192.0.2.9", "name": "ADMIN", "ips": ["192.0.2.9"], "accepted": None}]),
        dict(F_WEB, accepted=None,
             devices=[{"id": "192.0.2.7", "name": "CAM01", "ips": ["192.0.2.7"],
                       "accepted": None}])]


def test_the_rule_errors_the_run_reported_are_passed_on(tmp_path, site):
    assert build_ctx(tmp_path, site)["rule_errors"] == RULE_ERRORS


def test_services_are_counted_over_every_device_and_ordered_by_spread(tmp_path, site):
    """The widest-spread service first, then by port number, so 8000 cannot precede 3389."""
    ctx = build_ctx(tmp_path, site)
    assert ctx["services"] == [
        {"port": 22, "proto": "tcp", "service": "ssh", "devices": 2,
         "examples": ["192.0.2.5", "192.0.2.9"]},
        {"port": 80, "proto": "tcp", "service": "http", "devices": 1, "examples": ["192.0.2.7"]},
        {"port": 445, "proto": "tcp", "service": "smb", "devices": 1, "examples": ["192.0.2.5"]},
        {"port": 3389, "proto": "tcp", "service": "ms-wbt-server", "devices": 1,
         "examples": ["192.0.2.9"]},
        {"port": 8000, "proto": "tcp", "service": "http-alt", "devices": 1,
         "examples": ["192.0.2.5"]}]


def test_coverage_lists_agents_and_hosts_without_one_grouped_by_role(tmp_path, site):
    """A camera or an unknown host has no role worth asking about, so it is listed on its own."""
    ctx = build_ctx(tmp_path, site)
    assert ctx["coverage"] == {
        "checked": True,
        "siem_configured": True,               # this site's site.yml names a SIEM; see the next test
        "with_agent": [{"id": "192.0.2.5", "name": "FILE01", "agent_name": "file01.lab"}],
        "not_reporting": [], "status_unknown": [],
        "without_agent_by_role": {"workstation": ["192.0.2.9"]},
        "without_agent_other": ["192.0.2.7"],
        "previous_agents": [],                   # FM1: no address here was handed on from an agent
        "alerts": ALERTS}


def test_a_site_that_names_no_siem_says_so_in_the_coverage_context(tmp_path, site):
    """`siem: {type: none}` is read from the site, not guessed from the run: the flag is what
    section 4 turns on, and every other figure in the context is untouched by it. A run with no
    site folder at all keeps the old wording, because nothing in the folder says what the site was
    configured with."""
    none_root = tmp_path / "no-siem"
    make_site(none_root, name="none-site", siem=NO_SIEM)
    none = load_site("none-site", root=none_root)
    assert none.siem_type == "none"
    assert build_ctx(tmp_path / "run-none", none)["coverage"]["siem_configured"] is False
    assert build_ctx(tmp_path / "run-siem", site)["coverage"]["siem_configured"] is True
    assert build_ctx(tmp_path / "run-unsited", None)["coverage"]["siem_configured"] is True


def test_the_summary_of_a_site_with_no_siem_says_that_instead_of_naming_a_siem(tmp_path, site):
    """The summary is what a reader skims, so it cannot promise a SIEM figure this site has no
    source for: the agent line and the alerts line go, and the one line section 4 carries stands in
    for both. A site that does name a SIEM keeps both sentences, unchanged — see the test above."""
    none_root = tmp_path / "no-siem-summary"
    make_site(none_root, name="none-site", siem=NO_SIEM)
    points = build_ctx(tmp_path / "run-none-summary",
                       load_site("none-site", root=none_root))["summary_points"]
    assert points == [
        "SMB signing not required: 1 device (FILE01)",
        "No Wazuh agent: 2 devices (CAM01, ADMIN)",
        "2 open problems: 1 critical, 1 high, 0 medium, 0 low.",
        "These counts leave out what was not probed. 1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, SMB, web, TLS or SSH",   # B9 items 1-3
        "No SIEM is configured for this site"]
    assert not [p for p in points if "SIEM agent" in p or "SIEM alerts" in p], points
    assert build_ctx(tmp_path / "run-siem-summary", site)["summary_points"][-2:] == [
        "1 of 3 devices run an active SIEM agent", "The SIEM raised 7 alerts about the scan"]


def test_the_summary_of_a_site_with_no_siem_still_reports_what_the_scan_saw(tmp_path, site):
    """Only the two SIEM sentences are keyed on the flag: the findings and the severity counts are
    the run's own, and an unsited run (which cannot know what the site was configured with) keeps
    today's two sentences."""
    none_root = tmp_path / "no-siem-summary2"
    make_site(none_root, name="none-site", siem=NO_SIEM)
    none = build_ctx(tmp_path / "run-none-summary2", load_site("none-site", root=none_root))
    assert none["summary_points"][1] == "No Wazuh agent: 2 devices (CAM01, ADMIN)"
    assert none["summary_points"][2] == "2 open problems: 1 critical, 1 high, 0 medium, 0 low."
    unsited = build_ctx(tmp_path / "run-unsited-summary", None)["summary_points"]
    assert unsited[-2:] == ["1 of 3 devices run an active SIEM agent",
                            "The SIEM raised 7 alerts about the scan"]


def test_the_changes_since_the_previous_run_are_the_diff_as_written(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["changes"] == {"previous": "20261110_100000", "new": ["192.0.2.9"],
                              "gone": ["192.0.2.4"], "changes": DIFF["changes"],
                              "agents": {"before": 1, "after": 1},
                              "versions_unchecked": None,       # an older diff.json has no such key
                              "versions_baseline_left_out": None,
                              # NEXT 507 (D7): no baseline run folder in this fixture, so no previous count
                              "previous_devices": None, "new_cap": 8, "new_mostly": False}


def test_the_action_list_is_one_row_per_finding_in_finding_order(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["actions"] == [
        {"severity": "critical", "title": "SMB signing not required",
         "action": "Require SMB signing on every file server.", "devices": 1},
        {"severity": "high", "title": "No Wazuh agent",
         "action": "Enrol the host with the Wazuh manager.", "devices": 2},
        {"severity": "info", "title": "Web panel exposed",
         "action": "Confirm the panel should face the LAN.", "devices": 1}]


def test_method_reports_stages_tools_fragile_hosts_and_the_site_scope(tmp_path, site):
    """Stages in run.json's own order, the tools this run recorded, and the site's three scope
    files with their comments and blank lines dropped. The one data-handling sentence is part of
    this dict too, and so are this host's pre-run gaps — a host the doctor found nothing to say
    about records them as an empty list, not as a missing key: section 7 has exactly these parts
    and no others."""
    ctx = build_ctx(tmp_path, site)
    assert ctx["method"] == {
        "pre_run_gaps": [],
        "stage_times": [],      # Z0 (scan-speed Task 13): this run recorded no estimates
        "scanner_load": None,   # NEXT 514: this run recorded no load averages above its cores
        "speed": None,          # NETLIMIT-2: this run recorded no intensity
        "stages": [
            {"name": "discover", "state": "done", "reason": None, "counts": {"hosts": 4}, "plain": None, "clause": None, "configured": False, "no_host": False},
            {"name": "ports", "state": "done", "reason": None, "counts": {"open": 6}, "plain": None, "clause": None, "configured": False, "no_host": False},
            {"name": "versions", "state": "done", "reason": None, "counts": {}, "plain": None, "clause": None, "configured": False,
             "no_host": False},   # B9 item 7: no "probed" count recorded, which is not a 0
            {"name": "web", "state": "skipped", "reason": "site has no nuclei templates",
             "counts": {}, "plain": "This step did not run in this scan.", "clause": "This step did not run in this scan", "configured": False, "no_host": False},   # r7c: main prints `plain`
            {"name": "wazuh", "state": "done", "reason": None,
             "counts": {"agents_active": 1, "alerts_from_scan": 7}, "plain": None, "clause": None, "configured": False, "no_host": False},
            {"name": "analyse", "state": "done", "reason": None,
             "counts": {"devices": 3, "findings": 3, "rule_errors": 1}, "plain": None, "clause": None, "configured": False, "no_host": False}],
        "templates": None,       # NEXT 355: the web stage was skipped, so no template set was used
        "raw_left": 0,           # NEXT 388(b): no results file was left raw
        # NEXT 411: the services the lookup passed over, with why; no stage counted "possible"
        "unversioned": {"rows": [{"ip": "192.0.2.5", "port": 8000, "proto": "tcp", "service": "http-alt",
                                  "why": "the service named no product in what it answered"},
                                 {"ip": "192.0.2.7", "port": 80, "proto": "tcp", "service": "http",
                                  "why": "fragile device: left alone, so its version was not read"}], "total": 2, "more": 0},
        "possible_counted": False,
        "tools": TOOL_VERSIONS,
        "fragile_devices": 1,
        "targets_refused": [],          # NEXT 467 r1: the annex's raw rows; none for a run with no names
        "targets_refused_line": None,   # NEXT 467: this run was pointed at no names, so none got no scan
        "auto_fragile": None,    # Z7: this run never classified (before schema 1.2)
        "hypervisor": None,      # HYPERVISOR-CHECK-30N 5d: no device was a hypervisor candidate
        # NEXT 168 R4: L1 always with a ports stage (this planted run.json recorded no signatures: the short sentence), L2 none
        "hypervisor_limits": {"missed": hvwords.missed_line(None), "cleared": None},
        "tier_reads": None,      # NEXT 343 T10: no tier record, so no words (shown from T11)
        "self_fix": [],          # NEXT 624c2: no acted record, so no self-fix words
        "site_scope": {"allow": ["192.0.2.0/29"], "deny": ["192.0.2.1/32"],
                       "fragile": ["192.0.2.7/32"]},
        "retention": DEFAULT_RETENTION_LINE,
        "analyst": {"included": False, "why_not": "the analyst was not run on this run",
                    "why_not_plain": "the analyst was not run on this run"},
        # NEXT 495c: the listener's one method sentence, None on this old run (its own tests pin the words)
        "listener": None}


def test_method_states_the_site_s_own_retention_policy(tmp_path):
    """The site that wrote `retention: {raw_days: 30, derived_days: 180, keep_last: 2}` has to be the
    site section 7 describes: this site's numbers, not the product's, so a reader of the report can
    check what will be purged against what this site decided (M7b Task 12)."""
    make_site(tmp_path, retention=RETENTION_BLOCK)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    assert ctx["method"]["retention"] == RETENTION_LINE


def test_the_retention_line_names_the_policy_and_nothing_else():
    """No address, no run id, no client name: the sentence is the same on every report of this site,
    so nothing that identifies a host or a client can ride along with it. (`Example Org` is the
    committed example site's display_name, sites/example/site.yml:3.)"""
    for word in (ORG, "Example Org", "Example", "SOC", "192.0.2", RUN_ID, EID):
        assert word not in RETENTION_LINE, word
    assert SITE not in RETENTION_LINE.lower()      # the site's own name, in any case


# --- the pre-run host check the run carries (M7 Task 10) -----------------------------------------

def test_method_carries_the_pre_run_gaps_the_run_recorded(tmp_path, site):
    """The list section 7 repeats is run.json's own, item for item and in its own order, the one the
    run was started past first at its head: the report adds nothing and reorders nothing."""
    run_dir = plant(tmp_path, gaps=GAPS)
    got = build_context(run_dir, site, NOW)["method"]["pre_run_gaps"]
    assert got == GAPS
    assert got == json.loads((run_dir / "run.json").read_text(encoding="utf-8"))["pre_run_gaps"]


def test_a_clean_host_records_the_gaps_as_an_empty_list(tmp_path, site):
    """A host the doctor checked and found nothing missing about is one answer, and a run nobody
    checked is another (the next test); a bare absent key would let the page call an unchecked host
    clean, so the context says `[]` for the host that passed."""
    assert build_ctx(tmp_path, site)["method"]["pre_run_gaps"] == []


def test_the_gaps_are_names_and_never_a_descriptor_value(tmp_path, site):
    """E3: the draft's `env` map is dropped. The site's `env.json` holds this host's real address
    and its distro, a run folder is treated as sensitive (spec §12) and section 7 has no reader who
    needs the value — so the site may have a descriptor and the method section still carries gap
    names and nothing measured off the host."""
    plant_descriptor(site.dir)
    method = build_context(plant(tmp_path, gaps=GAPS), site, NOW)["method"]
    assert method["pre_run_gaps"] == GAPS
    assert "env" not in method
    assert DESC_ADDRESS not in json.dumps(method)
    assert "labos" not in json.dumps(method)


def test_a_run_written_before_the_key_still_builds(tmp_path, site):
    """An `env.json`-less, gap-less run.json from before M7 loads as the run it is: the context
    builds, the run needs no re-writing, and it carries no gap names to report. Which of the three
    sentences the page prints from that is section 7's business (tests/test_report_render.py)."""
    ctx = build_context(unrecord_gaps(plant(tmp_path, gaps=GAPS)), site, NOW)
    assert ctx["method"].get("pre_run_gaps") in ([], None)


def test_appendix_a_lists_every_device_with_its_addresses_and_open_ports(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["appendix_inventory"] == [
        {"id": "192.0.2.5", "other_ips": ["192.0.2.6"], "name": "FILE01",
         "vendor": "Apple, Inc.", "role": "server", "guess": None, "agent": "file01.lab",
         "agent_status": "active", "ports": "22/tcp, 445/tcp, 8000/tcp"},
        {"id": "192.0.2.7", "other_ips": [], "name": "CAM01", "vendor": "Canon",
         "role": "camera", "guess": None, "agent": "no", "agent_status": "absent", "ports": "80/tcp"},
        {"id": "192.0.2.9", "other_ips": [], "name": "ADMIN", "vendor": "",
         "role": "workstation", "guess": None, "agent": "no", "agent_status": "absent",
         "ports": "22/tcp, 3389/tcp"}]


def test_appendix_b_lists_every_port_that_gave_a_product(tmp_path, site):
    """Two hosts answered http with no product at all, so neither is in this appendix."""
    ctx = build_ctx(tmp_path, site)
    assert ctx["appendix_versions"] == [
        {"id": "192.0.2.5", "port": 22, "proto": "tcp", "service": "ssh",
         "product": "OpenSSH 8.9", "not_exact": None},
        {"id": "192.0.2.5", "port": 445, "proto": "tcp", "service": "smb",
         "product": "Samba smbd 4.16", "not_exact": None},
        {"id": "192.0.2.9", "port": 22, "proto": "tcp", "service": "ssh",
         "product": "OpenSSH 9.6", "not_exact": None},
        {"id": "192.0.2.9", "port": 3389, "proto": "tcp", "service": "ms-wbt-server",
         "product": "xrdp", "not_exact": None}]


def test_appendix_c_lists_the_web_results_of_each_device(tmp_path, site):
    ctx = build_ctx(tmp_path, site)
    assert ctx["appendix_web"] == [
        {"id": "192.0.2.5", "name": "FILE01", "templates": ["apache-verify"], "carried": {}, "where": {}},
        {"id": "192.0.2.7", "name": "CAM01", "templates": ["tech-detect"], "carried": {}, "where": {}}]   # NEXT 335: no web_services
    assert ctx["web_carry"] is None                    # nothing carried: no line, no mark


# --- what a run may be missing ------------------------------------------------------------------

def test_a_run_with_no_site_names_no_organisation_and_keeps_raw_stamps(tmp_path):
    """An M1 run folder, with no site to take a name or a zone from: the stamps stay as run.json
    holds them, and the report says it does not know whose network this is."""
    ctx = build_ctx(tmp_path, None, site_name="", engagement=None)
    assert ctx["meta"]["org"] == "Unknown organisation"
    assert ctx["meta"]["footer"] == "Unknown organisation"
    assert ctx["meta"]["site"] is None and ctx["meta"]["engagement"] is None
    assert ctx["meta"]["started"] == STARTED and ctx["meta"]["finished"] == FINISHED
    assert ctx["meta"]["generated"] == NOW.isoformat()
    assert ctx["method"]["site_scope"] is None
    assert ctx["method"]["retention"] is None          # section 7 then says it does not know
    assert ctx["kpis"]["devices"] == 3                 # the rest of the report is unaffected


def test_a_site_that_gives_no_footer_signs_the_report_with_its_org_name(tmp_path):
    make_site(tmp_path, footer="")
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    assert ctx["meta"]["footer"] == ORG


def test_a_run_with_no_wazuh_file_says_its_alerts_were_not_checked(tmp_path, site):
    ctx = build_ctx(tmp_path, site, over={"wazuh.json": None})
    assert ctx["kpis"]["alerts_from_scan"] is None         # unknown, not zero
    assert ctx["coverage"]["alerts"] is None
    assert ctx["summary_points"][-2:] == ["1 of 3 devices run an active SIEM agent",
                                         "SIEM alerts were not checked"]
    # the inventory still says every device's agent state was looked up, so coverage is a fact
    assert ctx["kpis"]["agents"]["checked"] is True


def test_hosts_whose_agent_state_was_never_looked_at_read_as_not_checked(tmp_path, site):
    """The wazuh stage was skipped: an inventory every device says nothing about proves nothing."""
    unchecked = [dict(d, wazuh=None, wazuh_checked=False) for d in DEVICES]
    ctx = build_ctx(tmp_path, site, over={"inventory.json": unchecked, "wazuh.json": None})
    assert ctx["kpis"]["agents"] == {"checked": False, "devices": 0, "addresses": 0,
                                     "not_reporting": 0, "status_unknown": 0}
    assert ctx["coverage"]["checked"] is False
    assert ctx["coverage"]["with_agent"] == []
    assert "SIEM agent coverage was not checked in this run" in ctx["summary_points"]


@pytest.mark.parametrize("diff", [None, {"previous": None, "new": [], "gone": [],
                                        "changes": [], "agents": None}])
def test_a_run_with_nothing_to_compare_against_reports_no_changes(tmp_path, site, diff):
    """No diff.json at all (an M1 run) and a first comparable run both mean nothing to show."""
    assert build_ctx(tmp_path, site, over={"diff.json": diff})["changes"] is None


def test_an_old_run_json_that_recorded_no_tool_versions_says_so(tmp_path, site):
    run_dir = plant(tmp_path)
    body = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    del body["tools"]                                     # written before versions were recorded
    (run_dir / "run.json").write_text(json.dumps(body), encoding="utf-8")
    assert build_context(run_dir, site, NOW)["method"]["tools"] == {}


# --- ordering, truncation and nameless hosts ----------------------------------------------------

def test_findings_are_ordered_worst_first_whatever_order_the_file_holds(tmp_path, site):
    ctx = build_ctx(tmp_path, site, over={"findings.json": {"findings": list(reversed(FINDINGS)),
                                                            "rule_errors": RULE_ERRORS}})
    assert [f["severity"] for f in ctx["findings"]] == ["critical", "high", "info"]
    assert [a["severity"] for a in ctx["actions"]] == ["critical", "high", "info"]


def test_a_summary_point_that_names_five_devices_cuts_the_list_with_an_ellipsis(tmp_path, site):
    hosts = [("192.0.2.2", "N02"), ("192.0.2.3", "N03"), ("192.0.2.4", "N04"),
             ("192.0.2.5", "N05"), ("192.0.2.6", "N06")]
    devices = [device(ip, netbios=name, role="workstation",
                      ports=[port(3389, service="ms-wbt-server", product="xrdp")])
               for ip, name in hosts]
    hits = [{"id": ip, "name": name} for ip, name in hosts]
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": devices, "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [dict(F_SMB, title="Remote desktop exposed",
                                            action="Restrict RDP.", devices=hits)],
                          "rule_errors": []}})
    assert ctx["summary_points"] == [
        "Remote desktop exposed: 5 devices (N02, N03, N04…)",
        "1 open problem: 1 critical, 0 high, 0 medium, 0 low.",
        "0 of 5 devices run an active SIEM agent",
        "SIEM alerts were not checked"]


def test_an_exposed_service_names_at_most_five_example_devices(tmp_path, site):
    hosts = [f"192.0.2.{n}" for n in range(2, 8)]          # six devices, all answering ssh
    devices = [device(ip, role="workstation",
                      ports=[port(22, service="ssh", product="OpenSSH 9.6")]) for ip in hosts]
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": devices, "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [], "rule_errors": []}})
    assert ctx["services"] == [{"port": 22, "proto": "tcp", "service": "ssh", "devices": 6,
                                "examples": hosts[:5]}]


def test_a_device_that_sent_no_name_at_all_is_listed_by_its_address(tmp_path, site):
    """Nothing identified it, so every table and sentence that wants a name takes the address."""
    host = device("192.0.2.7", ports=[port(80, service="http")])
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": [host], "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [dict(F_AGENT, devices=[{"id": "192.0.2.7", "name": ""}])],
                          "rule_errors": []}})
    assert ctx["findings"][0]["devices"] == [{"id": "192.0.2.7", "name": "192.0.2.7",
                                              "ips": ["192.0.2.7"], "accepted": None}]
    assert ctx["summary_points"][0] == "No Wazuh agent: 1 device (192.0.2.7)"
    assert ctx["appendix_inventory"] == [
        {"id": "192.0.2.7", "other_ips": [], "name": "192.0.2.7", "vendor": "",
         "role": "unknown", "guess": None, "role_why": "services seen, no matching rule",
         "agent": "no", "agent_status": "absent", "ports": "80/tcp"}]


# --- refusals ----------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["inventory.json", "findings.json"])
def test_a_run_that_was_never_analysed_is_refused(tmp_path, site, name):
    run_dir = plant(tmp_path, artefacts=run_files({name: None}))
    with pytest.raises(ReportError, match="run has no inventory; run analysis first"):
        build_context(run_dir, site, NOW)


@pytest.mark.parametrize("name", ["run.json", "inventory.json", "findings.json"])
def test_a_run_whose_required_file_is_corrupt_is_refused(tmp_path, site, name):
    run_dir = plant(tmp_path)
    (run_dir / name).write_text(JUNK, encoding="utf-8")
    with pytest.raises(ReportError):
        build_context(run_dir, site, NOW)


def test_a_folder_with_no_run_json_at_all_is_not_a_run(tmp_path, site):
    run_dir = plant(tmp_path)
    (run_dir / "run.json").unlink()
    with pytest.raises(ReportError):
        build_context(run_dir, site, NOW)


@pytest.mark.parametrize("name, mangle", [
    ("findings.json", lambda r: r["findings"][0].update(severity="catastrophic")),
    ("findings.json", lambda r: r["findings"][0].pop("severity")),
    ("inventory.json", lambda r: r[0].pop("ips")),
    ("inventory.json", lambda r: r[0].pop("ports")),
    ("inventory.json", lambda r: r[0].update(ports=[{"port": 22}])),
])
def test_a_malformed_record_is_a_refusal_naming_the_run_not_a_traceback(tmp_path, site, name, mangle):
    # hand-edited or imported folders: the console turns a ReportError into a notice, anything
    # else into a 500
    run_dir = plant(tmp_path)
    path = run_dir / name
    data = json.loads(path.read_text(encoding="utf-8"))
    mangle(data)
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ReportError, match="malformed"):
        build_context(run_dir, site, NOW)



# --- M5 Task 8: appendix D (SMB fingerprint) and E (TLS and SSH weaknesses) --------------------
SMB_FACTS = {"domain": "lab.example", "os": "Windows Server 2019", "smbv1": True,
             "null_auth": False, "dc": True}
TLS_ISSUE = {"port": 443, "id": "TLS1", "kind": "protocol", "severity": "LOW",
             "finding": "offered (deprecated)", "cve": ""}
SSH_AUDIT = {"port": 22, "software": "OpenSSH_8.9p1", "fail": ["ssh-rsa", "hmac-sha1"], "warn": 2,
             "cves": ["CVE-2021-41617"]}
M5_DEVICES = [dict(AGENTED, smb=SMB_FACTS, tls_issues=[TLS_ISSUE], ssh=[SSH_AUDIT]),
              dict(CAMERA, smb=None, tls_issues=[], ssh=[]),
              dict(WORKSTATION, smb=None, tls_issues=[],
                   ssh=[dict(SSH_AUDIT, fail=[], warn=0, cves=[])])]     # clean: no row
M5_STAGES = {**STAGES, "smb": StageState(state="done"), "tls": StageState(state="done"),
             "ssh": StageState(state="done")}


def test_appendix_d_lists_each_smb_fingerprint(tmp_path, site, monkeypatch):
    monkeypatch.setitem(globals(), "STAGES", M5_STAGES)
    ctx = build_ctx(tmp_path, site, over={"inventory.json": M5_DEVICES})
    assert ctx["appendix_smb"] == {"checked": True, "rows": [
        {"id": "192.0.2.5", "name": "FILE01", "domain": "lab.example", "os": "Windows Server 2019",
         "signing": "not-required", "smbv1": "enabled", "dc": True}]}


def test_appendix_e_lists_tls_issues_and_ssh_audits_with_something_to_say(tmp_path, site,
                                                                           monkeypatch):
    monkeypatch.setitem(globals(), "STAGES", M5_STAGES)
    ctx = build_ctx(tmp_path, site, over={"inventory.json": M5_DEVICES})
    e = ctx["appendix_tls_ssh"]
    assert e["tls_checked"] and e["ssh_checked"]
    assert e["tls"] == [{"id": "192.0.2.5", "name": "FILE01", "port": 443, "issue": "TLS1",
                         "severity": "low", "finding": "offered (deprecated)", "cve": "",
                         "tool_severity": None, "why": None}]
    assert e["ssh"] == [{"id": "192.0.2.5", "name": "FILE01", "port": 22,
                         "software": "OpenSSH_8.9p1", "fail": "ssh-rsa, hmac-sha1", "warn": 2,
                         "cves": "CVE-2021-41617"}]


def test_appendices_d_and_e_of_a_run_that_never_ran_those_stages_say_not_checked(tmp_path, site):
    ctx = build_ctx(tmp_path, site)                  # the M4 run: no smb, tls or ssh stage
    assert ctx["appendix_smb"] == {"checked": False, "rows": []}
    assert ctx["appendix_tls_ssh"] == {"tls_checked": False, "ssh_checked": False,
                                       "tls": [], "ssh": []}


# --- M7 Task 14: the site's accepted risks, and the file that would not read -----------------------
#
# One exception is one rule on one device (`scanengine/exceptions.py`), so a finding is accepted only
# when EVERY device it names is excepted for its rule and still in date (`app/rundata.py:245-265`,
# the one rule the page and the report share). An exception annotates: it removes no finding, changes
# no KPI and asks no action to be dropped, and one that has lapsed says nothing at all. The dates
# below are a year out and months lapsed, so a report that reads `today` off its `now` (13 Nov 2026)
# and one that reads it off the machine's clock say the same words, and no test here can go stale.

EXC_RULE = "rdp-exposed"        # a real product rule id (config/rules.yml:84): no unknown-id line
EXC_UNTIL = date(2027, 3, 31)   # after NOW: in date on the day this report is built
EXC_LAPSED = date(2026, 1, 31)  # before NOW: lapsed, so it annotates nothing
EXC_APPROVER = "A. Reviewer"
EXC_REASON = "RDP is reachable only from the admin jump host"
EXC_HOSTS = ("192.0.2.9", "192.0.2.7")        # every device of the one finding the site accepts
EXC_TITLE = "RDP reachable on the LAN"
EXC_ACTION = "Restrict RDP to an admin source range; confirm NLA."
EXC_UNTIL_TEXT = f"accepted until {EXC_UNTIL}"            # the date, never a word about how far off
EXC_ACCEPTED = f"Accepted risk by {EXC_APPROVER} — {EXC_REASON}."
EXC_FALSE_POSITIVE = f"Marked false positive by {EXC_APPROVER} — {EXC_REASON}."
EXC_COUNT_LINE = "1 of 2 findings are accepted for a date; an accepted finding is still listed."
EXC_PROBLEM_HEADING = ("These site exception lines could not be read, so what they would have "
                       "annotated is unknown:")
EXC_NOT_SIGNED = {"rule": EXC_RULE, "device": EXC_HOSTS[0], "decision": "accepted-risk",
                  "reason": EXC_REASON, "expires": EXC_UNTIL}          # nobody signed it
EXC_PROBLEM = f"{EXCEPTIONS_FILE}: exceptions[0] ({EXC_RULE}): missing approver"
# The run these tests build: a finding the site has accepted on every device it names, and one it has
# not. The second names a host the first does too, so an exception is pinned to its own rule and
# spills to no other finding on the same device.
EXC_ACCEPT = {"rule": EXC_RULE, "severity": "high", "title": EXC_TITLE, "action": EXC_ACTION,
              "devices": [{"id": EXC_HOSTS[0], "name": "ADMIN"},
                          {"id": EXC_HOSTS[1], "name": "CAM01"}]}
EXC_DOC = {"findings": [EXC_ACCEPT, dict(F_WEB)], "rule_errors": RULE_ERRORS}


def exception_item(**over) -> dict:
    """One well-formed item; `device=`, `expires=` or `decision=` say which part to change."""
    base = {"rule": EXC_RULE, "device": EXC_HOSTS[0], "decision": "accepted-risk",
            "reason": EXC_REASON, "approver": EXC_APPROVER, "expires": EXC_UNTIL}
    base.update(over)
    return base


def plant_exceptions(site_dir: Path, *items) -> Path:
    """A site folder's own `exceptions.yml`, written as its owner writes it."""
    path = site_dir / EXCEPTIONS_FILE
    path.write_text(yaml.safe_dump({"exceptions": list(items)}, sort_keys=True), encoding="utf-8")
    return path


def accept_both_hosts(site_dir: Path) -> Path:
    """The file that covers EVERY device of `EXC_ACCEPT`: one item per host, one decision."""
    return plant_exceptions(site_dir, exception_item(), exception_item(device=EXC_HOSTS[1]))


def exc_run(tmp_path: Path, doc: dict | None = None, **run) -> Path:
    """A planted run holding the exception findings. It records a vulns stage, so §2b follows §2 and
    the findings section has the bounds a real report's has."""
    return plant(tmp_path, artefacts=run_files({"findings.json": doc or EXC_DOC}),
                 stages={**STAGES, "vulns": StageState(state="done")}, **run)


def test_a_site_that_has_written_no_exceptions_file_counts_none(tmp_path, site):
    """Every site starts without an exceptions file, and a report is not allowed to notice: no
    count, no problem line, the same report as before M7."""
    ctx = build_context(exc_run(tmp_path), site, NOW)
    assert ctx["accepted_count"] == 0
    assert ctx["exception_problems"] == []


def test_a_finding_the_site_accepted_on_every_device_is_counted_once(tmp_path, site):
    accept_both_hosts(site.dir)
    ctx = build_context(exc_run(tmp_path), site, NOW)
    assert ctx["accepted_count"] == 1                   # this finding, and only this one
    assert ctx["exception_problems"] == []              # a well-formed file complains about nothing


def test_an_exception_annotates_a_finding_and_removes_nothing(tmp_path, site):
    """An accepted finding keeps its row, its severity count and its summary sentence: the report
    annotates what the run found and never rewrites it (spec §8d site loop)."""
    accept_both_hosts(site.dir)
    ctx = build_context(exc_run(tmp_path), site, NOW)
    assert [f["rule"] for f in ctx["findings"]] == [EXC_RULE, "web-panel"]
    assert ctx["kpis"]["findings_by_severity"] == {"critical": 0, "high": 1, "medium": 0, "low": 0,
                                                   "info": 1}
    assert ctx["summary_points"][0] == f"{EXC_TITLE}: 2 devices (ADMIN, CAM01)"
    assert ctx["actions"][0]["action"] == EXC_ACTION     # the acceptance asks for no less work


def test_every_device_of_an_accepted_finding_carries_its_own_date(tmp_path, site):
    """The annotation is a per-device fact, because an exception is one rule on one device: the
    finding's line is only ever drawn from all of them, and a device the site never excepted — on
    this rule or on any other — carries nothing."""
    accept_both_hosts(site.dir)
    ctx = build_context(exc_run(tmp_path / "both"), site, NOW)
    dated = [d["accepted"]["until"] for d in ctx["findings"][0]["devices"]]
    assert dated == [EXC_UNTIL, EXC_UNTIL]
    # CAM01 is excepted for `rdp-exposed` only: the web-panel finding on the same host says nothing.
    assert ctx["findings"][1]["devices"][0]["accepted"] is None


def test_a_finding_excepted_on_only_one_device_is_not_a_finding_accepted(tmp_path, site):
    """Half a finding signed off is not one finding signed off (the same rule the findings page
    applies, `app/rundata.py:245-265`): nothing is counted, and the date belongs to the one device."""
    plant_exceptions(site.dir, exception_item())         # 192.0.2.9 of the two hosts
    ctx = build_context(exc_run(tmp_path), site, NOW)
    assert ctx["accepted_count"] == 0
    assert ctx["exception_problems"] == []
    devices = ctx["findings"][0]["devices"]
    assert devices[0]["accepted"]["until"] == EXC_UNTIL
    assert devices[1]["accepted"] is None


def test_an_expired_exception_counts_nothing_and_complains_nothing(tmp_path, site):
    """An exception covers the date the site wrote and lapses after it, so the finding reappears by
    itself (`scanengine/exceptions.py:124-135`) — and a lapsed item is no problem with the file."""
    plant_exceptions(site.dir, exception_item(expires=EXC_LAPSED),
                     exception_item(device=EXC_HOSTS[1], expires=EXC_LAPSED))
    ctx = build_context(exc_run(tmp_path), site, NOW)
    assert ctx["accepted_count"] == 0
    assert ctx["exception_problems"] == []


def test_a_line_the_site_cannot_read_is_a_problem_and_changes_no_count(tmp_path, site):
    """One bad item costs one exception and buys one problem line (`scanengine/exceptions.py:57-91`),
    and the run's own figures are exactly what they are for a run whose site wrote nothing: a site
    file is a different document from these artefacts and moves no number in them."""
    plant_exceptions(site.dir, EXC_NOT_SIGNED)           # every key but the approver
    hurt = build_context(exc_run(tmp_path / "bad"), site, NOW)
    whole = build_context(exc_run(tmp_path / "clean"), site, NOW)
    assert hurt["exception_problems"] == [EXC_PROBLEM]
    assert hurt["accepted_count"] == 0
    assert hurt["kpis"] == whole["kpis"]
    assert hurt["rule_errors"] == whole["rule_errors"] == RULE_ERRORS
    assert hurt["findings"] == whole["findings"]         # two findings, neither annotated, both listed


def test_a_run_that_recorded_no_site_reads_no_exceptions_and_raises_nothing(tmp_path, site):
    """The path the draft missed: an M1 folder, or a site deleted since, has no site file to read,
    and the report says nothing about exceptions rather than failing — the same guard that keeps the
    scope files and the retention line out (`report.py:331`, `report.py:475`). The same folder read
    with its site does annotate."""
    accept_both_hosts(site.dir)
    run_dir = exc_run(tmp_path)
    unsited = build_context(run_dir, None, NOW)
    assert unsited["accepted_count"] == 0
    assert unsited["exception_problems"] == []
    assert build_context(run_dir, site, NOW)["accepted_count"] == 1
# --- a CDN edge is labelled as an edge (Task 9) --------------------------------------------------
# inventory.build puts a web service's CDN label and the name it was answered under on the device
# record; the report then says what that makes the device, among its other identity lines, and what
# its ports describe. No rule fires on an edge's ports, so this line is the whole of it.
EDGE = dict(AGENTED, cdn="cloudflare", cdn_names=["app.example.com"],
            ports=[port(2052, service="http"), port(2053, service="https"),
                   port(8880, service="http-alt")])
EDGE_INVENTORY = [EDGE, CAMERA, WORKSTATION]
EDGE_NOTE = "These ports describe the CDN's edge, not the origin."


def test_the_report_says_what_an_edge_is(tmp_path, site):
    """One line per labelled name, where the device's name, vendor and role are."""
    ctx = build_ctx(tmp_path, site, over={"inventory.json": EDGE_INVENTORY})
    rows = {r["id"]: r for r in ctx["appendix_inventory"]}
    assert rows["192.0.2.5"]["cdn"] == ["CDN edge for app.example.com"]
    assert "cdn" not in rows["192.0.2.7"]              # not an edge: no such line to read


def test_an_edge_device_annotates_its_ports(tmp_path, site):
    """The ports themselves are still listed as they answered; the sentence says what they are."""
    ctx = build_ctx(tmp_path, site, over={"inventory.json": EDGE_INVENTORY})
    rows = {r["id"]: r for r in ctx["appendix_inventory"]}
    assert rows["192.0.2.5"]["ports"] == "2052/tcp, 2053/tcp, 8880/tcp"
    assert rows["192.0.2.5"]["ports_note"] == EDGE_NOTE
    assert "ports_note" not in rows["192.0.2.7"]       # only an edge's ports need saying so
