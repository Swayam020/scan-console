"""The scan builder's scope lists (P5 G3): POST /scans/scope-lists appends to a site's scope.deny or
scope.fragile, and `panel` is what /scans/new shows of both lists.

The route is allow-only: the form carries `token`, `site`, `kind` and `entries`, each exactly once, and nothing
else (a field it does not know, such as a removal, refuses the whole POST); `site` must be a site name and is
loaded with `load_site` before any path is built; `kind` is "deny" or "fragile", never a file name. The
token is checked first, so a foreign page's POST is a 403 and nothing more. The append itself is
`scanengine.scopelists.append_entries`, run under the manager's lock and slot lock
(`ScanManager.while_site_idle`): refused with 409 while a scan of this site runs or starts. Success is a
303 back to /scans/new?site=<name> carrying only counts; a refusal is a small page with fixed words and a
link back (400, 409, or 500 when the write itself failed), never a path or an exception's text (NEXT 582).
"""
import logging
import re
from datetime import datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from app.console import Console, console
from app.manager import RunInProgress
from app.security import check_token
from scanengine import auditlog, scopelists
from scanengine.scopelists import KINDS, ScopeListRefused
from scanengine.site import NAME_RE, Site, SiteError, load_site

router = APIRouter()
LOG = logging.getLogger("scan-console.scopelists")

FIELDS = ("token", "site", "kind", "entries")
LIST_SHOWN = 200                   # entries listed per file on the page; the rest are counted
COUNT_RE = re.compile(r"[0-9]{1,3}")
ONLY_ADDS = "this form only adds entries to scope.deny or scope.fragile; nothing else is changed here"
ONCE = "the form must carry the site, the list and the entries once each"
BAD_KIND = "the list must be deny or fragile"
BAD_NAME = "the site is not a valid site name"
SITE_UNUSABLE = "this site cannot be used here: its site.yml or a scope file does not load; the console's log has the detail"
RUNNING = "a scan of this site is running or starting: add entries after it ends"
NO_MANAGER = "this console has no scan manager, so it cannot change a site's lists"
SCOPE_UNREADABLE = "this site's scope files cannot be read; the console's log has the detail"


def _refused(request: Request, c: Console, status: int, words: str, name: str | None):
    back = f"/scans/new?{urlencode({'site': name})}" if name is not None else "/scans/new"
    return c.render(request, "scope_list_refused.html", {"words": words, "back": back}, status)


@router.post("/scans/scope-lists")
async def add_scope_entries(request: Request):
    """Append the posted entries to one of the site's two lists; see the module docstring for the order."""
    c = console(request)
    form = await request.form()
    tokens = form.getlist("token")
    check_token(c, tokens[0] if len(tokens) == 1 and isinstance(tokens[0], str) else None)
    sites, kinds, entries = form.getlist("site"), form.getlist("kind"), form.getlist("entries")
    name = sites[0] if len(sites) == 1 else None
    site_name = name if isinstance(name, str) and NAME_RE.fullmatch(name) else None
    if any(key not in FIELDS for key in form.keys()):
        return _refused(request, c, 400, ONLY_ADDS, site_name)
    if len(sites) != 1 or len(kinds) != 1 or len(entries) != 1:
        return _refused(request, c, 400, ONCE, site_name)
    if site_name is None:
        return _refused(request, c, 400, BAD_NAME, None)
    kind = kinds[0]
    if not isinstance(kind, str) or kind not in KINDS:
        return _refused(request, c, 400, BAD_KIND, site_name)
    try:
        nets = scopelists.parse_entries(entries[0])
    except ScopeListRefused as exc:
        return _refused(request, c, exc.status, exc.words, site_name)
    try:
        done = await run_in_threadpool(_append, c, site_name, kind, nets)
    except ScopeListRefused as exc:
        return _refused(request, c, exc.status, exc.words, site_name)
    query = {"site": site_name, "scope_kind": kind, "scope_added": len(done.added),
             "scope_listed": len(done.already)}
    return RedirectResponse(url=f"/scans/new?{urlencode(query)}", status_code=303)


def _load(c: Console, name: str) -> Site:
    try:
        return load_site(name, c.sites_root)
    except (SiteError, OSError) as exc:
        LOG.warning("site %r: its lists cannot be changed: %s", name, exc)
        raise ScopeListRefused(SITE_UNUSABLE) from None


def _append(c: Console, name: str, kind: str, nets) -> scopelists.Added:
    """The append under the manager's locks: the site loaded and judged again there (a refusal before
    the lock is only the cheap early answer), so nothing that changed while this POST waited is missed."""
    if c.manager is None:
        raise ScopeListRefused(NO_MANAGER)
    refusal = scopelists.site_refusal(_load(c, name), kind)
    if refusal:
        raise ScopeListRefused(refusal)
    manager = c.manager
    now = manager.clock()                      # the console's clock (a test's seam): naive is local time
    if not isinstance(now, datetime):
        raise ScopeListRefused(scopelists.NOT_WRITTEN, 500)
    now = now if now.tzinfo is not None else now.astimezone()
    audit = c.runs_root / name / auditlog.AUDIT
    try:
        return manager.while_site_idle(name, lambda: scopelists.append_entries(
            _load(c, name), kind, nets, now=now, audit=audit))
    except RunInProgress:
        raise ScopeListRefused(RUNNING, 409) from None


def panel(site: Site, query) -> dict:
    """What /scans/new shows of the site's two lists: the entries (LIST_SHOWN of each, the rest counted),
    whether the add form is offered and why not, and the note a successful append redirected with
    (counts only, read from the query and shown only when they are plain small numbers)."""
    try:
        scope = site.scope()                    # read now: the files can change under a loaded site
    except (ValueError, OSError) as exc:
        LOG.warning("site %r scope cannot be read: %s", site.name, exc)
        return {"error": SCOPE_UNREADABLE, "lists": [], "note": None}
    lists = []
    for kind, fname in KINDS.items():
        nets = [str(n) for n in (scope.deny if kind == "deny" else scope.fragile)]
        try:
            refusal = scopelists.site_refusal(site, kind)
        except ScopeListRefused as exc:
            refusal = exc.words
        lists.append({"kind": kind, "file": fname, "shown": nets[:LIST_SHOWN],
                      "more": max(0, len(nets) - LIST_SHOWN), "count": len(nets), "refusal": refusal})
    return {"error": None, "lists": lists, "note": _note(query)}


def _note(query) -> str | None:
    kind, added, listed = (query.get("scope_kind"), query.get("scope_added", ""),
                           query.get("scope_listed", ""))
    if kind not in KINDS or not COUNT_RE.fullmatch(added) or not COUNT_RE.fullmatch(listed):
        return None
    words = f"{int(added)} added to {KINDS[kind]}"
    return words + (f"; {int(listed)} already listed" if int(listed) else "")
