"""The scope page: what a site is, what it was approved to do, what this machine can run, and
what the guard last let through — one read-only page, no forms, nothing cached.

Every fact here is read from the site folder and the runs tree at request time, so an engagement
written a minute ago is on the next page load, and a scope file edited under a stale approval
shows both its new text and the new hash that made the approval stale. The SIEM's credential file
is named by path and never read: its bytes are the Wazuh password, and a console that pasted them
into a page would put the secret in every screenshot of this page.

A site that will not load is a panel, not a crash: the tool status and the audit tail are the two
blocks that explain why the last run of any site went wrong, and they belong to no site file, so
a broken `site.yml` — or a site folder moved away while its runs stayed — still gets the whole
page, with the engine's own refusal in `id="site-error"` where the summary would be.

Engagements are read with the engine's own loader and checker, one row per file, and a file that
will not load costs its own row and not the table: the row says invalid and quotes the engine's
reason, the same words `scan engagement check` prints. Validity is judged the way the CLI judges
a run's — window, ranges, profiles, scope hash, at this instant — with the engagement's own first
range and first profile standing in for the run that would use it (an approval of names and no
range has no first range, and is judged without the range test), so the two checks a reader here
cares about, the window and the hash, are read exactly as they are on the command line.

The audit tail is the last fifty readable records of `runs/<site>/audit.jsonl` and every rotation of
it, in file order, oldest first — a rotation is this site's own history, left there by `scan purge`
rather than truncated away, so it is read (scanengine/auditlog.py:49-56). The log is appended to by a
process this one does not control, so a torn or hand-edited line is skipped, not fatal. An allowed
call shows how many addresses it let through; a refusal shows the guard's own reason, escaped like
everything else on the page.

The tool inventory is reached as `tools.inventory()` through the module, never imported by name:
the pages and the tests must be looking at the same attribute. The site name is checked against
the engine's own `NAME_RE` before the disk is touched, so a URL can name neither a folder above
the sites root nor a name the engine would never have accepted.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request

from app.console import Console, console
from scanengine import auditlog, authorisation, engagement, tools
from scanengine.site import NAME_RE, SiteError, hash_files, load_site, scope_sha256

router = APIRouter()

AUDIT_TAIL = 50                 # rows shown, however long the log is: the newest of them last
UNREADABLE = "(this file cannot be read right now)"


def _text(record: dict, key: str) -> str:
    """An audit record's string field, or "": the log is a text file other processes append to."""
    value = record.get(key)
    return value if isinstance(value, str) else ""


def _tool_rows() -> list[dict]:
    """The inventory a run of this site would have started with, as the table shows it: found is
    a path, and privileged is only ever true of a raw tool that was found with the caps."""
    rows = []
    for name, info in tools.inventory().items():
        rows.append({"name": name, "found": bool(info.path), "path": info.path or "",
                     "privileged": bool(info.path) and bool(info.privileged)})
    return rows


def _file_text(path: Path) -> str:
    """A scope file's own text, or a line saying it could not be read: a block that showed
    nothing would read as a file that allows nothing."""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, ValueError):        # unreadable, or not text at all
        return UNREADABLE


def _engagement_rows(site, now: datetime) -> list[dict]:
    """One row per engagements/*.yml, name order: the approval as the engine reads it, and —
    through the engine's own check — every reason it does not cover a run started right now.
    A file that will not load is a row saying invalid with the loader's reason, so one
    half-edited approval does not take the table, or the page, down."""
    rows = []
    for f in sorted(site.engagements_dir().glob("*.yml")):
        eid = f.stem
        try:
            eng = engagement.load_engagement(site, eid)
        except (ValueError, OSError) as exc:     # EngagementError, bad bytes, unreadable file
            rows.append({"id": eid, "valid": False, "reasons": [str(exc)], "approver_name": "",
                         "approver_role": "", "approver_email": "", "window_start": "",
                         "window_end": "", "ranges": [], "profiles": []})
            continue
        # The engagement's own first range and first profile stand in for the run that would use
        # it: those two checks then say nothing this table could mean, and window and scope hash
        # — the two a reader here came for — are read as the CLI reads them. An approval of names
        # and no range at all has no first range: None judges it without the range test.
        first = eng.ranges[0] if eng.ranges else None
        problems = engagement.check(eng, site, first, eng.profiles[0], now=now)
        rows.append({"id": eng.id, "valid": not problems, "reasons": problems,
                     "approver_name": eng.approver_name, "approver_role": eng.approver_role,
                     "approver_email": eng.approver_email,
                     "window_start": eng.start.isoformat(), "window_end": eng.end.isoformat(),
                     "ranges": list(eng.ranges), "profiles": list(eng.profiles)})
    return rows


def _audit_tail(c: Console, site: str) -> list[dict]:
    """The last AUDIT_TAIL readable records of this site's guard log and every rotation of it, file
    order kept: a line that is not a JSON object is not a row, and a log that is missing,
    half-written or unreadable is simply a table with nothing in it. `targets` is the count for an
    allowed call and None for anything else, so a refusal's row cannot borrow an allowed call's
    number.

    Rotations are read because they are this site's own history: a purge rotates the log rather than
    truncating it (scanengine/auditlog.py:77), so a site whose live `audit.jsonl` holds one handover
    line did not spend that week doing nothing. The walk starts at the newest file and the newest
    line of it and stops the moment the cap is full, so an over-large rotation the page will never
    show rows from is never opened."""
    rows = []
    for log in reversed(auditlog.audit_files(c.runs_root / site)):   # newest rotation last of all
        try:
            text = log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue                                    # this file costs its rows, not the page
        for line in reversed(text.splitlines()):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            targets = record.get("targets")
            rows.append({"ts": _text(record, "ts"), "result": _text(record, "result"),
                         "tool": _text(record, "tool"),
                         "targets": len(targets) if isinstance(targets, list) else None,
                         "reason": _text(record, "reason")})
            if len(rows) == AUDIT_TAIL:
                break
        if len(rows) >= AUDIT_TAIL:
            break
    rows.reverse()                                      # file order again: oldest first, newest last
    return rows


@router.get("/sites/{site}/scope")
def scope_page(request: Request, site: str):
    """This site's summary, scope files, hash, approvals, tool status and audit tail. A name that
    cannot be one is a 404 before the disk is touched; a site that will not load is a 200 with an
    error panel, because the tool status and the audit tail are site-independent facts and are
    often the reason a reader came."""
    c = console(request)
    if not NAME_RE.fullmatch(site):
        raise HTTPException(status_code=404, detail=f"no site {site} on record")
    site_error = None
    try:
        site_obj = load_site(site, c.sites_root)
    except (SiteError, OSError) as exc:             # a bad site is a panel, not a 500
        site_obj, site_error = None, str(exc)
    context = {"site": site, "error": site_error, "info": None, "files": [], "sha": None,
               "engagements": [], "quickstart": False, "tools": _tool_rows(), "audit": _audit_tail(c, site)}
    if site_obj is not None:
        context["info"] = {"display_name": site_obj.display_name, "timezone": site_obj.timezone,
                           "siem_type": site_obj.siem_type, "siem_host": site_obj.siem_host or "",
                           "credential": str(site_obj.credential_file)
                                       if site_obj.credential_file is not None else ""}
        # One block per file the site has: the three required ones, plus `scope.hosts` when there
        # is one. This is the list the hash below is computed over, so the page can neither show a
        # file the hash ignores nor hide one it covers.
        context["files"] = [{"name": name, "text": _file_text(site_obj.dir / name)}
                            for name in hash_files(site_obj.dir)]
        try:
            context["sha"] = scope_sha256(site_obj.dir)
        except SiteError:                           # gone between the load and the hash
            context["sha"] = None
        context["engagements"] = _engagement_rows(site_obj, datetime.now(timezone.utc))
        context["quickstart"] = authorisation.site_refusal(site_obj) is None   # not example, not managed
    return c.render(request, "scope.html", context)
