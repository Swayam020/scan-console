"""`scan doctor` (spec §8d step 2 `:464-467`): what this host cannot do, said before a run costs it
twenty minutes.

One record per check — an id, a verdict, the reason, the one command that fixes it, and whether it
stops `scan run` — so the CLI, the report and a run's own `pre_run_gaps` say the same
words about the same host. Two kinds of failing check, tellable apart: one that stops the run and
one that only annotates it, because spec §5 `:129-130` is the standing rule — a missing tool makes
its stage skipped with a reason, never a failure of a run — and spec §12 `:572-576` lists the
variances (no ARP on a routed subnet, no root and no caps, no egress) a client host is allowed to
have. Nothing here is invented where the product already says it: an identity failure repeats
`ToolInfo.rejected` verbatim (`scanengine/tools.py:153-155`), the raw-socket fix is the setcap line
of spec §5 `:132-136` the operator runs by hand, since the app never calls sudo, and only
`tools.STAGE_TOOLS` is asked about at all, because a tool no stage calls is nobody's gap
(`app/main.py:78-82`).

What the host has is **injected**, never looked up beside it: the caller hands the
`tools.inventory(probe=True)` dict a run has already built (`scanengine/cli.py:175`), so a doctor
run costs no extra execution. What a run would need comes from `selected` — the stage list it would
run, the profile's or `--stages` — so a tool only an unselected stage needs can never stop it (E1);
`scan doctor`'s own default is the `standard` profile's stages, the list the New-scan page offers.

The three knowledge sources are read from what is handed in beside them, and each says something
even when its input says nothing: a vendor table that is not at `oui_path` (default
`oui.DEFAULT_OUI`), a templates tree this site's own `nuclei_templates` does not point at, and a KB
the caller could not open at all (`kb_meta=None`) are three facts about the host, not three absences
of input. The feed ages come in as `(feed_name, retrieved_at)` rows — the two fields of a
`VulnStore.iter_meta()` row an age needs — because the KB the doctor dates has to be the KB the
vulns step will read, `SCAN_VULNKB` and all (`scanengine/vulns.py:59-61`). The SIEM and the analyst
endpoint (`siem_agents`, `analyst_probe`, both behind `--probe`) are the checks that add nothing when
nothing was injected to read — one question excepted, because it is not a question: a site declaring
`siem.type: none` is stated ok on the site's own word, with no connector built and nothing asked
outside this host. The four checks of the site's own folder are of the folder, so they read it: the
descriptor, the approvals, the scope files, and — from what the caller's loader said, because that
loader is Task 11's — the exceptions, with a descriptor a caller has already read taken over
`descriptor` rather than read a second time. `site` and `now` are carried by every entry point from
the start, because a fix line names the site it fixes and every age is counted from somewhere.

What a run is refused for is this same list through `for_run`, which drops the approvals the run is
not using: `scan run` and the New-scan page print the blocking checks' fix lines and exit 2, and
record the rest in that run's own `pre_run_gaps` (`scanengine/cli.py`, `app/web_scans.py`)."""
import urllib.error
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from scanengine import analyse, authorisation, authority, engagement, environment, oui, tools, webcarry
from scanengine.analyst_validate import AnalystError
from scanengine.text import plural
from scanengine.site import SCOPE_FILES, Site
from scanengine.vulnkb.update import ALL_FEEDS
from scanengine.vulns import GET_A_KB

# How old each knowledge source may be before the doctor says so (days, hours for the descriptor):
# spec §8d "Knowledge freshness" `:491-492`. 30 and 24 are the E1 blocking pair — a knowledge base
# that stale answers a question wrongly rather than not at all, and a descriptor that stale
# describes a host that may no longer be there.
OUI_MAX_AGE_DAYS = 90
TEMPLATES_MAX_AGE_DAYS = webcarry.TEMPLATES_MAX_AGE_DAYS      # 30: the report warns at the same age (NEXT 355)
FEED_MAX_AGE_DAYS = 7
KB_HARD_MAX_AGE_DAYS = 30
ENV_MAX_AGE_HOURS = 24

NOT_FOUND = "not found on PATH (~/.local/bin first)"
INSTALL = "install it (see README: Tool installation)"
REPLACED = "replace it: the binary at {path} is not {name}"
# NEXT 393: a probe that ran out of time twice says nothing about the binary, so its fix is to ask again
# on a quieter machine, never to replace a binary that may be fine. The tool still is not used. A binary
# that really hangs would say this for ever, so the fix ends on the hand check (`tools.hand_check`, the
# identity probe's own argv) that tells a busy machine from a hung binary; nothing here runs it. Only the
# fix line says it: the detail is the row's path-free `rejected`, which a run records for its report.
BUSY = "try again in a few minutes: the machine was too busy to confirm {name}; " + tools.HAND_CHECK
# NEXT 444 (442 r1 NIT-A): a genuine but old build is not a wrong binary, so REPLACED's words are false
# for it. The detail already says what its help lacks; the fix says the one move that changes it.
TOO_OLD_FIX = "install a newer {name} (see README: Tool installation)"
NO_RAW = "no raw sockets: SYN and UDP fall back"
RAW_OK = "raw sockets available"
# spec §5 `:132-136`: a step the operator runs by hand on each raw-socket tool; the app never calls
# sudo, so this can only ever annotate a run and never fix one.
SETCAP = "sudo setcap cap_net_raw,cap_net_admin+eip $(which {name})"
# The knowledge fixes, each the one move that changes the thing: the command `cmd_update_oui`
# implements (`scanengine/cli.py:507-517`), the site file itself for the tree the web stage reads,
# and the vulns step's own sentence for the KB (`scanengine/vulns.py:38`) — the two commands the
# product ships, online and offline, never the updater's raw module invocation, which needs a
# confirm flag the console does not tell anyone about.
OUI_FIX = oui.FIX
TEMPLATES_FIX = "point site.yml nuclei_templates at a nuclei-templates tree"
# An absent table is what the analyse step itself says, verbatim, in findings.json's warnings
# (`scanengine/analyse.py:13-14, 59`): the run loses the roles a maker gives, not the run.
OUI_OLD = "IEEE vendor table is {days} days old"
NO_TEMPLATES = "no templates at {path}: no web finding from a template"
# NEXT 355: the set's age is its install date (templates-checksum.txt, rewritten by every `nuclei -ut`), never a release date
TEMPLATES_OLD = "nuclei templates {version} installed {days} days ago (over {limit}): flaws published since are not checked"
TEMPLATES_AGE_UNKNOWN = ("nuclei templates {version}: install date not recorded (templates-checksum.txt missing or not "
                         "readable), so their age is unknown")
TEMPLATES_BUMP = "run the reviewed template bump (docs/ops/template-bump.md)"
NO_KB = "no vulnerability KB to look this run up in: the report lists no CVEs"
NO_FEED = "no {name} data loaded"
FEED_OLD = "{name} is {days} days old"
FEED_STALE = "{name} is {days} days old: a CVE published since then is simply not there"
# The two probes: each is asked only when a caller injected one, what `--probe` pays for. Neither
# ever stops a run. A site that declares no SIEM is spec §8b `:337-339`'s honest "not checked", and
# an endpoint that did not answer is the sense the pipeline already gives that same site's skipped
# analyst stage (`scanengine/pipeline.py:148-151`; the reason the report prints is built at
# `scanengine/report.py:323-326`).
NO_SIEM = "site declares no SIEM: agent coverage is not checked"
SIEM_GAP = "{kind} SIEM did not answer: {error}"
SIEM_ANSWERED = "{host}: {n} agent rows"
SIEM_DROPPED = ", {n} register lines were not rows"
# The credential file is `stat`'ed to choose the line below and never read: it holds the SSH
# password, and the only thing in the product that reads it is the askpass helper the connector
# starts (`scanengine/wazuh.py:120-127`). Both probes' other fix names the site's own `site.yml`,
# in full, so a host serving several sites says which file to open.
SIEM_CRED_FIX = "put the site's SSH credential file at {path}"
SIEM_FIX = "check {site} siem: host and credential_file against the manager"
ANALYST_ADVISORY = "advisory only: this run will carry no analyst notes"
ANALYST_MODELS = "{url}: {n} models offered"
# `/models` is called nowhere else in the product — the only call it makes is
# `POST <url>/chat/completions` (`scanengine/analyst_prompt.py:75`) — so an endpoint that answered
# and will not list its models has still answered, which is an ok and not a gap.
MODELS_UNSUPPORTED = "endpoint answered, `/models` unsupported"
UNSUPPORTED_ANSWERS = ("HTTP 404", "HTTP 405")
# ANALYST-400: one line on whether the endpoint takes strict JSON. A refusal is a pass — `ask`
# retries once without it and the prompt already asks for JSON in text — so it reads as a note.
ANALYST_FORMAT_OK = "accepts response_format"
ANALYST_FORMAT_REFUSED = "refuses response_format: the analyst will fall back to plain JSON"
FORMAT_NO_VERDICT = "the response_format probe gave no verdict"
ANALYST_FIX = "check {site} analyst: url against the model endpoint"
# The site's own folder: the descriptor, the approvals, the scope, the exceptions. Each of the first
# three says something a run either refuses on or silently works around, so each line names the one
# command that changes it, always for this site (`scan doctor --site`, `scan engagement new --site`).
# The three descriptor lines are the exception that stops nothing, and why is in `_env_check`.
NO_ENV = "no environment descriptor: run scan doctor --detect"
ENV_OLD = "environment descriptor is {hours:.0f} h old"
ENV_UNCONFIRMED = "unconfirmed: {kinds}"
DETECT_FIX = "scan doctor --site {site} --detect"
# One confirm line per check, naming the first kind still waiting: `environment.confirm` vouches for
# one kind at a time (`scanengine/environment.py:424, 435-439`), so the fix a reader runs is one
# word, not a list they would have to split.
CONFIRM_FIX = "scan doctor --site {site} --confirm {kind}"
# The approval gap every new site meets, and the command that closes it — after the scope, because
# the approval hashes the three scope files (`scanengine/engagement.py:254`).
NO_ENGAGEMENT = "no engagement: scan run will refuse"
NEW_ENGAGEMENT_FIX = "scan engagement new --site {site} … (after editing scope.*)"
# A site with no approval at all may still be a free/internal one (D-24a): the one-time
# acknowledgement comes first, the engagement for a managed client after it.
NO_ENGAGEMENT_FIX = "scan quickstart --site {site} (free/internal), or " + NEW_ENGAGEMENT_FIX
# The acknowledgement a free run is authorised by, judged against this host now (`check_ack`).
AUTHORISATION_FIX = "scan quickstart --site {site}, or scan site authorise --site {site}"
# A scope of nothing is the one scope problem the loader cannot refuse on: comments parse to no nets
# (`scanengine/scope.py:37-39`), so `allows` answers False for every address and a run would scan
# nothing at all. The fix names the folder, since it is usually one of the three files, not one.
NO_ALLOW = "scope.allow allows no address: a run over this site would scan nothing"
SCOPE_FIX = "write the ranges this site may scan into {path}"
# A deny list of nothing is the other scope problem the loader cannot refuse on, and it stops
# nothing on its own: the site has a scope, it just excludes nothing from it, so every address in
# `scope.allow` is fair game — the printer, the camera, the host someone was asked not to wake. The
# two ways out are one line each, so the fix names both (`scanengine/site.py`: `_no_deny_list`).
NO_DENY = ("scope.deny has no entries: nothing is excluded from scope.allow "
           "(declare it with no_deny_list in site.yml)")
NO_DENY_FIX = ("write the addresses never scanned into {deny}, "
               "or declare it with no_deny_list in {yml}")
# The ok line of a site that declared it: the counts the reader came for, with the declaration in
# the place the deny count would have been.
DECLARED_DENY = "no deny list (declared: {reason})"
# The three verdicts, and the indent that starts a fix line under the id of the check it fixes.
MARKS = {"ok": "[ok ]", "warn": "[WARN]", "miss": "[MISS]"}
FIX_INDENT = " " * (len(MARKS["miss"]) + 1)        # mark plus its space, so the fix is under the id
# What each stage cannot run without, read off the stage itself. Each set is that stage's route: the
# stage runs when any one of the tools in it is there, so a tool a stage can do without is not a gap
# worth refusing a run for.
#   discover  the nmap sweep; arp-scan only adds to it (stages/discover.py:28, 53-59)
#   ports     naabu when it is there, one nmap connect scan when it is not (stages/ports.py:23-38)
#   versions  nmap -sV, the only route it has (stages/versions.py:20)
#   smb       nxc, or the stage skips with the reason (stages/smb.py:22-23)
#   web       httpx to confirm the services, nuclei to test them; it skips on neither alone
#             (stages/web.py:167-171)
#   tls       testssl.sh, or the stage skips (stages/tls.py:281-282)
#   ssh       ssh-audit, or the stage skips (stages/ssh.py:32-33)
#   wazuh     no tool at all: the SIEM answers over its own API, so nothing here blocks it
#   winreg    no tool of its own either: the reader is a script the stage skips without (Task 6, F1)
STAGE_REQUIRED: dict[str, frozenset[str]] = {
    "discover": frozenset({"nmap"}),
    "ports": frozenset({"naabu", "nmap"}),
    "versions": frozenset({"nmap"}),
    "smb": frozenset({"nxc"}),
    "web": frozenset({"httpx", "nuclei"}),
    "tls": frozenset({"testssl"}),
    "ssh": frozenset({"ssh-audit"}),
    "wazuh": frozenset(),
    # the reader is a script under NetExec's python, and a site with no cred: block cannot use it:
    # a missing one is the stage's own skip with a reason (review F1), never a refused standard run
    "winreg": frozenset(),
}


@dataclass(frozen=True)
class Check:
    """One thing the doctor looked at. `detail` is what this host said — for a rejected binary, its
    own words — `fix` the one command or file that would change it, and `blocking` whether a run is
    refused until it is done. Frozen: a verdict is one moment's reading of the host, and a later
    reading is a new check."""
    id: str
    ok: bool
    detail: str
    fix: str
    blocking: bool


def _usable(infos: dict, name: str) -> bool:
    """Whether this run may start the tool: found, and not turned away by the identity check — the
    same test a stage applies to an optional tool of its own (`stages/__init__.py:66-67`), so the
    doctor and the stage can never disagree about what it will actually use."""
    info = infos.get(name)
    return info is not None and bool(info.path) and not info.rejected


def _starved(infos: dict, selected) -> list[frozenset[str]]:
    """The routes of the selected stages this host cannot fill. A stage that was not selected is not
    asked, which is what keeps a tool the run would never start from stopping it (E1); a stage name
    the doctor does not know asks for nothing, and `wazuh` asks for no tool."""
    out = []
    for stage in selected:
        route = STAGE_REQUIRED.get(stage)
        if route and not any(_usable(infos, name) for name in route):
            out.append(route)
    return out


def _found(info: tools.ToolInfo) -> str:
    """What a usable tool is: the version it reported about itself where a probing inventory got one,
    and the path it was found at either way — the thing an operator can go and look at."""
    return f"{info.version} at {info.path}" if info.version else info.path


def _tool_checks(infos: dict, selected) -> list[Check]:
    """One check per tool a stage calls (`tools.STAGE_TOOLS`, scanengine/tools.py:18-20), read off
    the injected inventory. Not found, or found and identity-rejected: the guard runs whatever PATH
    order found and a name proves nothing (`scanengine/tools.py:133-141`), so a binary that could not
    say what it is is as unusable as an absent one and is treated the same way — it blocks only a
    stage that has no other way to run."""
    starved = _starved(infos, selected)
    checks = []
    for name in tools.STAGE_TOOLS:
        info = infos.get(name)
        if info is None or not info.path:
            detail, fix = NOT_FOUND, INSTALL
        elif info.rejected:
            # rejected either way (not usable, so it blocks a stage with no other route); only the
            # fix differs: a timed-out probe is asked again, a too-old build is superseded by a
            # newer one, a wrong binary is replaced
            detail = info.rejected
            if info.timed_out is True:
                fix = BUSY.format(name=name, check=tools.hand_check(name, info.path))
            elif info.too_old is True:
                fix = TOO_OLD_FIX.format(name=name)
            else:
                fix = REPLACED.format(path=info.path, name=name)
        else:
            checks.append(Check(f"tool:{name}", True, _found(info), "", False))
            continue
        blocks = any(name in route for route in starved)
        checks.append(Check(f"tool:{name}", False, detail, fix, blocks))
    return checks


def _caps_checks(infos: dict) -> list[Check]:
    """One check per raw-socket tool the guard may start (`tools.RAW_TOOLS`, scanengine/tools.py:17):
    uncapped, SYN and UDP fall back, which is a degradation the console and the report carry rather
    than a reason to refuse. A tool that is absent or rejected has its own check; no raw sockets is
    not a second gap on a binary that will not be started anyway."""
    out = []
    for name in sorted(tools.RAW_TOOLS):
        info = infos.get(name)
        if info is None or not info.path or info.rejected:
            continue
        out.append(Check(f"caps:{name}", info.privileged,
                         RAW_OK if info.privileged else NO_RAW,
                         "" if info.privileged else SETCAP.format(name=name), False))
    return out


def _days_since(when: datetime, now: datetime) -> int:
    """Whole days between a source's own timestamp and this reading of the host. A stamp ahead of
    `now` — a clock that moved, a file copied in from a newer host — reads as today, not as a
    negative age."""
    return max((now - when).days, 0)


def _as_moment(path: Path) -> datetime:
    """A file's own time, as the one thing about it that says when it arrived: both the OUI
    downloader and a `git pull` of a templates tree record nothing else, so the mtime is the date."""
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def _stamp(value) -> datetime | None:
    """A meta row's `retrieved_at` as a moment (`scanengine/vulnkb/store.py:121`): ISO-8601 as the
    store writes it, a naive stamp read as UTC, and one that is not a date at all as no date — a row
    that cannot be dated costs an age line, never a wrong one."""
    if not value:
        return None
    try:
        when = datetime.fromisoformat(str(value).strip())
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _oui_check(oui_path, now: datetime, selected=None) -> Check:
    """The IEEE vendor table (`scan update-oui`'s output, `scanengine/oui.py:5`). Absent, every
    vendor reads unknown and the roles given by maker are not assigned — said in the analyse step's
    own words rather than in a second version of them — and a table from last quarter still answers,
    from last quarter. Since Z0 a missing table, once any host is on-link, costs the scan its deep
    probes on every live host with an open port (the fragile check fails closed and judges no
    host; NO_VENDOR_TABLE_RUN says so). So a missing
    table is BLOCKING only when the run lists ports, or the selection is unknown (Swayam 24 Nov,
    PEN-RECS-24N-2, DQ3); otherwise it is reported and blocks nothing. `scan run --allow-gaps`
    still starts past it and records it. An old table only annotates: it still names makers."""
    path = Path(oui_path) if oui_path is not None else oui.DEFAULT_OUI
    if not path.is_file():
        # DQ3: blocking when the run lists ports (the fragile hand-off runs only after `ports`);
        # a run without it loses nothing to a missing table, the way a tool blocks only for a
        # stage that needs it (E1). `selected` None = not known: block (fail closed)
        needs = selected is None or "ports" in selected
        return Check("oui", False, analyse.NO_VENDOR_TABLE_RUN, OUI_FIX, needs)
    days = _days_since(_as_moment(path), now)
    if days > OUI_MAX_AGE_DAYS:
        return Check("oui", False, OUI_OLD.format(days=days), OUI_FIX, False)
    return Check("oui", True, f"IEEE vendor table at {path}, {days} days old", "", False)


def _templates_check(site: Site, now: datetime) -> Check:
    """The tree the site points `nuclei` at (`site.nuclei_templates`, scanengine/site.py:238): no
    tree, or one holding no template, and the web stage confirms the services and tests none of them
    — a hole in the report's web section, not a reason to refuse, since the example site's own value
    (`sites/example/site.yml:7`) points at a folder no client host is promised to have. NEXT 355: the
    set's age is its install date, the one the run stamps (webcarry.templates_stamp: the time on
    templates-checksum.txt, which every `nuclei -ut` rewrites), not the newest template's own time; no
    such file is an age not known. A detection two months old still detects, so an old or unknown age
    annotates and blocks nothing; the fix is the reviewed bump, never a refresh before a run."""
    tree = Path(site.nuclei_templates)
    found = sum(1 for _ in tree.glob("**/*.yaml")) if tree.is_dir() else 0
    if not found:
        return Check("nuclei-templates", False, NO_TEMPLATES.format(path=tree),
                     TEMPLATES_FIX, False)
    stamp = webcarry.templates_stamp(tree)
    version = stamp["templates_version"] or "(version not recorded)"
    when = _stamp(stamp["templates_installed"])
    if when is None:
        return Check("nuclei-templates", False, TEMPLATES_AGE_UNKNOWN.format(version=version),
                     TEMPLATES_BUMP, False)
    # calendar days in the doctor's own zone, as the report counts them in the site's (or the run's) (r1 S3): 23:00
    # yesterday is a day ago
    days = max((now.date() - when.astimezone(now.tzinfo).date()).days, 0) if now.tzinfo else _days_since(when, now)
    if days > TEMPLATES_MAX_AGE_DAYS:
        return Check("nuclei-templates", False,
                     TEMPLATES_OLD.format(version=version, days=days, limit=TEMPLATES_MAX_AGE_DAYS),
                     TEMPLATES_BUMP, False)
    age = "today" if days == 0 else f"{plural(days, 'day')} ago"
    return Check("nuclei-templates", True,
                 f"{tree}: {found} templates, {version}, installed {age}", "", False)


def _is_feed(name: str, family: str) -> bool:
    """Whether a meta row's feed name belongs to this family: a store writes NVD one row per year
    (`nvd-2019`, `nvd-modified`) and OVAL one per release and kind (`oval-jammy-cve`), KEV and EPSS
    one row each — the same folding `kb_as_of` applies to the same rows (`scanengine/vulns.py:113-
    125`). Matching the bare feed name alone would report a store holding both families missing
    both of them."""
    return name == family or name.startswith(family + "-")


def _kb_check(kb_meta, now: datetime) -> Check:
    """The vulnerability KB, from the meta rows of the store the caller opened (`kb_path()`, which
    honours `SCAN_VULNKB`, `scanengine/vulns.py:59-61`) — the KB this run would look services up in,
    so the doctor and the vulns step can never be dating two different files.

    No store at all, or a feed the updater knows (`update.ALL_FEEDS`) with no row under any of its
    names, and the lookup will not answer that question: an annotation, with the vulns step's own
    words as the fix. A feed past `KB_HARD_MAX_AGE_DAYS` is the one knowledge gap that stops the
    run: unlike the table and the templates, a KB this old answers a lookup **wrongly** — the CVEs
    published since the last fetch are simply not there — which is a wrong answer, not no answer."""
    if kb_meta is None:
        return Check("kb", False, NO_KB, GET_A_KB, False)
    rows = [(str(name), when) for name, when in kb_meta]
    stated, lines, stale = [], [], False
    for family in ALL_FEEDS:
        matching = [_stamp(when) for name, when in rows if _is_feed(name, family)]
        if not matching:
            lines.append(NO_FEED.format(name=family))
            continue
        dated = [when for when in matching if when is not None]
        if not dated:
            stated.append(f"{family} undated")
            continue
        days = _days_since(max(dated), now)
        stated.append(f"{family} {days} days old")
        if days > KB_HARD_MAX_AGE_DAYS:
            lines.append(FEED_STALE.format(name=family, days=days))
            stale = True
        elif days > FEED_MAX_AGE_DAYS:
            lines.append(FEED_OLD.format(name=family, days=days))
    return Check("kb", not lines, "; ".join(lines) if lines else ", ".join(stated),
                 "" if not lines else GET_A_KB, stale)


def _siem_fix(site: Site) -> str:
    """The one move for a SIEM that did not answer: a credential file not where the site says it is
    is a file move, anything else is the site's own `siem:` block. The file is `stat`'ed for the
    choice and never read — it holds the password."""
    cred = site.credential_file
    if cred is not None and not cred.exists():
        return SIEM_CRED_FIX.format(path=cred)
    return SIEM_FIX.format(site=site.dir / "site.yml")


def _agent_rows(rows) -> tuple[list, int]:
    """A connector's answer as rows, plus the register lines it could not read: one that read the
    register whole returns plain rows, one that read only part of it a `Register`, whose `.dropped`
    is the half it missed — the two shapes `Siem.agents()` may answer with (`scanengine/siem.py:15-
    19`). A register that was only half readable says so, rather than reading as a smaller fleet."""
    return list(getattr(rows, "agents", rows) or []), int(getattr(rows, "dropped", 0) or 0)


def _siem_check(site: Site, siem_agents) -> Check | None:
    """Agent coverage, asked of the site's own connector and only when one was injected: the
    connector is what opens the SSH session, so this is the question `--probe` pays for, and with no
    probe the doctor asks nothing outside this host and says nothing about the site's SIEM either.

    `siem.type: none` is a statement about the site, not a gap — spec §8b `:337-339` makes "agent
    coverage is not checked" the honest state a run carries — so it is an ok, and one that costs no
    call: a site declaring no SIEM has no connector to ask. Whatever the connector raises is the gap
    in its own words (`scanengine/wazuh.py:126-127`), and stops nothing: a SIEM that will not answer
    costs a run its agent findings, never the run (spec §5 `:129-130`). Rows of any age and a
    disconnected agent belong to the fleet-coverage finding, not here: this check only asks whether
    coverage could be looked at at all."""
    if site.siem_type == "none":
        return Check("siem", True, NO_SIEM, "", False)
    if siem_agents is None:
        return None
    try:
        rows = siem_agents()
    except Exception as exc:                        # its sentence, verbatim, in the gap's frame; broad: whatever the SIEM agent probe raises becomes its gap sentence
        return Check("siem", False, SIEM_GAP.format(kind=site.siem_type, error=exc),
                     _siem_fix(site), False)
    agents, dropped = _agent_rows(rows)
    detail = SIEM_ANSWERED.format(host=site.siem_host, n=len(agents))
    if dropped:
        detail += SIEM_DROPPED.format(n=dropped)
    return Check("siem", True, detail, "", False)


def _format_failure(exc: Exception) -> str:
    """Why the format probe failed, in words the doctor chose: allow-only, so no text the endpoint
    or the transport wrote reaches the row. An HTTP answer is its code, as `/models` words one
    (`scanengine/cli.py`: `_analyst_models`), never the server's reason phrase; the analyst
    client's own refusals (a redirect, an unreadable or unusable key file) keep their sentence,
    which never carries the key; anything else is named by its kind alone."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"the model endpoint answered HTTP {int(exc.code)}"
    if isinstance(exc, AnalystError):
        return str(exc)
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        return f"the model endpoint did not answer ({type(exc.reason).__name__})"
    return f"the model endpoint did not answer ({type(exc).__name__})"


def _analyst_check(site: Site, analyst_probe, analyst_format_probe=None) -> Check | None:
    """The site's own model endpoint, asked what models it has (`GET <url>/models`) and only when a
    probe was injected. A site with no `analyst:` block (`scanengine/site.py:403-413`) has no
    endpoint to have asked about, so it makes no check at all: silence, where an ok would read as a
    probe that happened, and the same answer the pipeline gives such a site, its analyst stage
    skipped with a reason (`scanengine/pipeline.py:150-151`).

    The product's only call to this endpoint is `POST <url>/chat/completions`
    (`scanengine/analyst_prompt.py:75`), so `/models` is an unverified question: an endpoint that
    answered and either refused the route — a 404 or a 405, the wording
    `scanengine/analyst_prompt.py:79` gives an HTTP answer — or listed nothing has still answered,
    which is an ok. One that did not answer is the sense the pipeline already uses for it — the run
    loses its notes and nothing else — so it annotates, carrying the endpoint's own reason along.

    `analyst_format_probe`, when the caller injected one (the CLI builds it under `--probe` and
    only then), adds the one line ANALYST-400 asks for: whether the endpoint accepts strict JSON.
    It is asked only after `/models` answered, so an endpoint that is not there costs one call, not
    two; a 400 there is a pass with a note, since `ask` falls back and the run still gets notes.
    Any other failure of that POST — a redirect refused, another HTTP code, no answer — is the call
    the run itself makes failing, so it is the same advisory gap a silent `/models` gives (r1 MF1),
    and so is an answer that is neither True nor False."""
    if site.analyst is None or analyst_probe is None:
        return None
    url = site.analyst.url
    try:
        answer = analyst_probe()
    except Exception as exc:  # broad: whatever the analyst probe raises becomes its advisory
        if any(code in str(exc) for code in UNSUPPORTED_ANSWERS):
            return Check("analyst", True, f"{url}: {MODELS_UNSUPPORTED}", "", False)
        return Check("analyst", False, f"{ANALYST_ADVISORY}: {exc}",
                     ANALYST_FIX.format(site=site.dir / "site.yml"), False)
    models = list(answer or [])
    said = (ANALYST_MODELS.format(url=url, n=len(models)) if models
            else f"{url}: {MODELS_UNSUPPORTED}")
    if analyst_format_probe is None:
        return Check("analyst", True, said, "", False)
    try:
        accepts = analyst_format_probe()
    except Exception as exc:  # broad, and closed: whatever the run's own POST raised is a gap
        return Check("analyst", False,
                     f"{ANALYST_ADVISORY}: {url}/chat/completions: {_format_failure(exc)}",
                     ANALYST_FIX.format(site=site.dir / "site.yml"), False)
    if accepts is True or accepts is False:
        return Check("analyst", True,
                     f"{said}; {ANALYST_FORMAT_OK if accepts else ANALYST_FORMAT_REFUSED}", "", False)
    return Check("analyst", False, f"{ANALYST_ADVISORY}: {url}/chat/completions: {FORMAT_NO_VERDICT}",
                 ANALYST_FIX.format(site=site.dir / "site.yml"), False)


def _env_age(d, now: datetime) -> float | None:
    """The descriptor's age in hours, counted between the two instants rather than between two wall
    clocks (`scanengine/environment.py:417-421`). A stamp that is not a date costs the age line,
    never a wrong one — the rule `_stamp` already gives a KB row."""
    try:
        return max(environment.age_hours(d, now), 0.0)
    except (TypeError, ValueError):
        return None


def _env_check(site: Site, now: datetime, descriptor) -> Check:
    """This site's own `env.json`, taken over `descriptor` when the caller has read one and read from
    the site folder otherwise: no descriptor, one past `ENV_MAX_AGE_HOURS`, and probed facts nobody
    has put a word on are three facts about the site folder, each with the one command that changes
    it (`scanengine/environment.py:404-414`, `:417-421`, `:100-103`).

    All three annotate, and none stops a run, which is the one deliberate asymmetry here: the
    console cannot reach `--detect` today — `app/manager.py:246-249` builds the engine's argv and has
    no doctor step — and a run is to detect one at its own start (plan Task 9, E2), so a blocking
    `env` check would lock a console-only operator out of every run for a gap the run itself is about
    to close."""
    d = descriptor if descriptor is not None else environment.load(site.dir)
    detect = DETECT_FIX.format(site=site.name)
    if d is None:
        return Check("env", False, NO_ENV, detect, False)
    age = _env_age(d, now)
    if age is not None and age > ENV_MAX_AGE_HOURS:
        return Check("env", False, ENV_OLD.format(hours=age), detect, False)
    unconfirmed = d.unconfirmed()
    if unconfirmed:
        return Check("env", False, ENV_UNCONFIRMED.format(kinds=", ".join(unconfirmed)),
                     CONFIRM_FIX.format(site=site.name, kind=unconfirmed[0]), False)
    at = site.dir / environment.ENV_FILE
    old = f", {age:.0f} h old" if age is not None else ""
    return Check("env", True, f"environment descriptor at {at}{old}, every kind confirmed",
                 "", False)


def _engagement_check(site: Site, eid: str, now: datetime) -> Check:
    """One approval, said in the scan form's own words because it is the form's own two calls:
    `load_engagement`, then `check` at this instant with the approval's first range and first profile
    standing in for the run that would use it (`app/web_scans.py:96-127`).

    The loader **raises** — a file edited after it was signed, or one predating checksums
    (`scanengine/engagement.py:186-193`) — and the page turns that into an invalid row rather than a
    traceback, so the doctor owes the reader the same: the refusal's sentence as the detail. The
    checker's problems are lines, joined into one detail (`:299-318`), and it reads the scope files
    itself — no `current_sha256` is passed — so a scope file that has gone is named, not merely
    missed. Either way it blocks, because this is the very problem `cmd_run` refuses on
    (`scanengine/cli.py:197, 208-213`)."""
    cid = f"engagement:{eid}"
    try:
        eng = engagement.load_engagement(site, eid)
    except (ValueError, OSError) as exc:                # the page's own pair, and its own treatment
        return Check(cid, False, str(exc), NEW_ENGAGEMENT_FIX.format(site=site.name), True)
    # an approval of names and no range has no first range: None judges it without the range test,
    # as the scan form does
    first = eng.ranges[0] if eng.ranges else None
    problems = engagement.check(eng, site, first, eng.profiles[0], now=now)
    if problems:
        return Check(cid, False, "; ".join(problems),
                     NEW_ENGAGEMENT_FIX.format(site=site.name), True)
    return Check(cid, True, f"approved to {eng.end.isoformat()} over "
                 f"{', '.join([*eng.ranges, *eng.hosts])}", "", False)


def _engagement_checks(site: Site, now: datetime) -> list[Check]:
    """One check per `engagements/*.yml`, in name order — the table the scan form's approval list
    shows, since a reader who came for one approval came for all of them (`app/web_scans.py:96`).

    A folder with none in it is not an empty table but a site that has never been approved:
    `cmd_run` loads an engagement before it starts anything (`scanengine/cli.py:197`), so this
    is the gap every new site meets first, and the fix is the command that writes one — after the
    scope, which the approval hashes (`scanengine/engagement.py:254`)."""
    files = sorted(site.engagements_dir().glob("*.yml"))
    if not files:
        return [Check("engagement", False, NO_ENGAGEMENT,
                      NO_ENGAGEMENT_FIX.format(site=site.name), True)]
    return [_engagement_check(site, f.stem, now) for f in files]


def _authorisation_check(site: Site, now: datetime, host) -> Check | None:
    """The acknowledgement a free run of this site would be authorised by, judged as `scan run`
    judges it (`authority.free_authority`): against this host's network now, read by `host` (the
    three `ip -4` texts). None for a site with no acknowledgement file: nothing to judge, and the
    host is not asked. Blocking, because it is the very problem a free run refuses on."""
    if not authorisation.ack_path(site).exists():
        return None
    refusal = authorisation.site_refusal(site)
    if refusal:
        # a managed site (or the template) is never run free: its file is not used, which stops
        # nothing an engagement run does, so it is a warning and no host is asked
        return Check("authorisation", False, f"{refusal}: {authorisation.ACK_FILE} is not used",
                     "", False)
    fix = AUTHORISATION_FIX.format(site=site.name)
    try:
        auth, problems = authority.free_authority(site, site.scope(), now, read_host=host)
    except (ValueError, OSError) as exc:                # a scope file the loader refuses
        return Check("authorisation", False, str(exc), fix, True)
    if problems or auth is None:
        # NEXT 434 (r2 NIT-B): quickstart and authorise refuse an unread default route with the same line, so no fix
        # command is offered for it: the line itself says to report it
        if authorisation.ROUTE_UNREAD in problems:
            fix = ""
        return Check("authorisation", False, "; ".join(problems) or "not judged", fix, True)
    r = auth.record
    return Check("authorisation", True,
                 f"acknowledged {r['cidr']} (gateway {r['gateway_mac'] or 'none recorded'}) by "
                 f"{r['by_user']} on {r['on_host']} at {r['at']}; a free run scans {auth.ranges[0]}",
                 "", False)


def _scope_check(site: Site) -> Check:
    """The three scope files, as the site loader requires them: each there, each parsing, and
    `scope.allow` allowing at least one address. Each of those three fails the check outright, with
    the loader's own message as the detail — `site.py:339-341`'s for a file that has gone,
    `scope.load_cidrs`'s for a line it cannot read (`scanengine/scope.py:37-43`), naming the file,
    the line number and `ipaddress`'s reason — because an operator who has run
    `scan engagement new` on this site sees those words there, and a second version of a parse error
    reads as two problems.

    An allow list of only comments is one the loader cannot refuse on: it parses to no nets, so
    `Scope.allows` answers False for every address (`scanengine/scope.py:60-66`) and a run over the
    site would scan nothing, which is a gap worth refusing on in its own right.

    An empty deny list is the same shape of fact and the opposite weight: the site can scan what it
    allows, it just has taken nothing out of it, so it is a `[WARN]` that a run records and starts
    despite (ONE-LIST #13). A site that means it writes `no_deny_list: "<reason>"` in its own
    site.yml (`scanengine/site.py`: `_no_deny_list`), and the reason takes the deny count's place in
    the ok line, where a reader is already looking at the size of the scope."""
    fix = SCOPE_FIX.format(path=site.dir)
    for fname in SCOPE_FILES:
        path = site.dir / fname
        if not path.is_file():
            return Check("scope", False, f"{path}: not found", fix, True)
    try:
        scope = site.scope()
    except ValueError as exc:
        return Check("scope", False, str(exc), fix, True)
    if not scope.allow:
        return Check("scope", False, NO_ALLOW, fix, True)
    if not scope.deny:
        if not site.no_deny_list:
            return Check("scope", False, NO_DENY, NO_DENY_FIX.format(
                deny=site.dir / "scope.deny", yml=site.dir / "site.yml"), False)
        denied = DECLARED_DENY.format(reason=site.no_deny_list)   # in the deny count's place
    else:
        denied = f"{len(scope.deny)} deny"
    return Check("scope", True, f"{site.dir}: {len(scope.allow)} allow, {denied}, "
                                f"{len(scope.fragile)} fragile", "", False)


def empty_deny_line(checks) -> str | None:
    """The one gap `scan run` says out loud at its start (ONE-LIST #13): a site that excludes
    nothing. Every other non-blocking check is left to `scan doctor`'s list and to that run's
    `pre_run_gaps`, because this one is not about this host but about what the run will not skip —
    so it is said once, in front of the operator, off the same check the doctor reports. None when
    the site denies something or has declared that it denies nothing."""
    return next((c.detail for c in checks if c.id == "scope" and c.detail == NO_DENY), None)


def _exception_checks(exceptions) -> list[Check]:
    """Task 11's loader's problems, one non-blocking check per line and one id each, so a reader can
    work through them: the loader keeps every item it could read and hands its problems over as
    lines, so a file with a broken item still excepts what it can and costs an annotation, never a
    refused run. No fix of ours — each line already names the file, the item and the key
    (`scanengine/exceptions.py`, plan Task 11). An absent file is that loader's own `([], [])`:
    every site starts without an exceptions file, so nothing to say and nothing to block."""
    if not exceptions:
        return []
    return [Check(f"exceptions:{i}", False, str(line), "", False)
            for i, line in enumerate(exceptions)]


def check_site(site: Site, *, now: datetime, selected, tools_infos: dict | None = None,
               oui_path=None, kb_meta=None, siem_agents=None, analyst_probe=None,
               analyst_format_probe=None, descriptor=None, exceptions=None, host=None) -> list[Check]:
    """Every check for this site on this host, in the order a reader fixes them: the tools a stage
    calls, then raw sockets, then the knowledge a run leans on, then the two probes, then this site's
    own folder — the descriptor, the approvals, the scope files, the exceptions, in that order,
    because a re-detection is run beside the approval it will be re-read with and the approval hashes
    the scope. `selected` is the stage list the run would run, `tools_infos` the inventory it would
    use.

    Nothing outside this site's folder is read that was not handed in, so a check with no injected
    input to read makes no check at all: a call that injects only the inventory gets these checks and
    no others, and only the CLI's own `--probe` will ask a SIEM or an analyst endpoint anything. Two
    kinds of check are the exception in the one way that matters: the knowledge checks read what is
    there, so a table, a tree or a KB that is *not* there is their answer, not their silence, and the
    site-folder checks read the folder, so they say something on every call — a descriptor a caller
    has already read may be handed over, but none being handed in means none read, not none asked
    about. `host` is the one host reader: given (the CLI's `scan doctor`), a site holding an
    acknowledgement gets one `authorisation` row judged against this host's network now, in place of
    the bare no-engagement row (D-24a); not given, no host is asked and the rows are today's."""
    infos = tools_infos if tools_infos is not None else tools.inventory(probe=True)
    probes = [c for c in (_siem_check(site, siem_agents),
                          _analyst_check(site, analyst_probe, analyst_format_probe))
              if c is not None]
    approvals = _engagement_checks(site, now)
    ack = _authorisation_check(site, now, host) if host is not None else None
    if ack is not None:
        # a site a free run may use: the acknowledgement's row is its one approval row, in place of
        # the bare no-engagement one; a managed site's warning sits beside its engagements
        if ack.ok or ack.blocking:
            approvals = [c for c in approvals if c.id != "engagement"]
        approvals = [*approvals, ack]
    return (_tool_checks(infos, selected) + _caps_checks(infos)
            + [_oui_check(oui_path, now, selected), _templates_check(site, now),
               _kb_check(kb_meta, now)]
            + probes + [_env_check(site, now, descriptor)] + approvals
            + [_scope_check(site)] + _exception_checks(exceptions))


def blocking(checks) -> list[Check]:
    """What stops `scan run`: the failing checks a selected stage has no way around. Empty means the
    run may start, gaps and all."""
    return [c for c in checks if not c.ok and c.blocking]


def for_run(checks, engagement_id: str | None = None, *, free_run: bool = False) -> list[Check]:
    """The checks one run is gated on, read out of everything `check_site` reported: every check
    except an approval of this site's that the run is not using.

    The doctor lists one check per `engagements/*.yml`, because a reader who came for one approval
    came for the table (`_engagement_checks`); a run has one approval, the id it was given, and
    `scan run` and the New-scan page have both just checked that one over the range and profile this
    run will use (`scanengine/cli.py:224-229`, `app/web_scans.py:198-199`). An expired or edited
    approval beside it is therefore another engagement's problem, and to refuse on it would be to
    refuse a run for a file it never read. The bare `engagement` id — a site with no approval at all
    — names no id and stays. Both readers of the gate take their lines off this one list, so a page
    and a child process can never disagree about what a run is refused for.

    `free_run=True` is a run with no engagement (D-24a): its authority was judged by `scan run`
    itself (`authority.free_authority`) before this, so every `engagement` and `engagement:<id>`
    check is dropped, the bare one too [R:S3, R2:N6]. An engagement run (an id given) drops the
    `authorisation` row: it is not using the acknowledgement. `None` with no `free_run` keeps
    today's meaning."""
    kept = []
    for c in checks:
        cid, sep, rest = c.id.partition(":")       # `engagement:<id>`, or one of the bare ids
        if cid == "engagement" and free_run:
            continue
        if cid == "authorisation" and engagement_id is not None and not free_run:
            continue
        if cid != "engagement" or not sep or rest == engagement_id:
            kept.append(c)
    return kept


def gap_lines(checks, overridden: bool = False) -> list[str]:
    """What a run stores as `pre_run_gaps`: every failing check's reason, the ones that stopped a run
    at its head and the ones that only annotate after it, so a reader reads the gap that mattered
    first.

    `overridden` is the shape for a run that started anyway — `--allow-gaps`, the console's ticked box:
    the blocking checks' reasons come back marked `started despite: `, the run's own record that a
    person read them and went ahead, and **once** each. Not also plain: a list that named one host's
    missing tool twice reads as two gaps, one of them never overridden, on a run that did start. With
    nothing blocking the two shapes are one list, so the caller that refused nothing needs no branch.
    The default is the doctor's own answer, for a reader that started nothing (`scan doctor --json`) and
    so overrode nothing."""
    stopped = blocking(checks)
    head = ([f"started despite: {c.detail}" for c in stopped] if overridden
            else [c.detail for c in stopped])
    return head + [c.detail for c in checks if not c.ok and not c.blocking]


def render(checks, site: Site) -> str:
    """The doctor's own output: one line per check — `[ok ]`, `[WARN]` for a gap that stops nothing,
    `[MISS]` for one that stops the run — each failure followed by its fix, indented to line up
    under the id. A clean host says nothing but its ok lines. `site` is what a fix line that names a
    file or a command of this site's names it for (Task 7); a knowledge check already names the
    file it read in its own detail, and no tool's fix names one."""
    lines = []
    for c in checks:
        mark = MARKS["ok" if c.ok else "miss" if c.blocking else "warn"]
        lines.append(f"{mark} {c.id} {c.detail}".rstrip())
        if not c.ok and c.fix:
            lines.append(f"{FIX_INDENT}fix: {c.fix}")
    return "\n".join(lines)
