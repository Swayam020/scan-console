"""What every page needs: the two roots, the run manager, the run listing and rendering.

Everything is re-read per request, so a site added on disk or a run the engine just wrote shows
up without a restart."""
import secrets
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import Request
from fastapi.templating import Jinja2Templates

from app import views
from scanengine.report_main import role_word
from scanengine.run import RUN_ID_RE, RunState
from scanengine.site import NAME_RE, SiteError, Theme, load_site

if TYPE_CHECKING:
    from app.manager import ScanManager      # Task 3; the shell works without it

APP_DIR = Path(__file__).resolve().parent
# P2b: `/` opens the new console (/ui); the classic dashboard moved to /classic, kept for old links
NAV = (("/ui", "Console"), ("/classic", "Dashboard"), ("/scans/new", "New scan"), ("/runs", "Runs"))
# On LAN only /ui is a page (UI-MOVE-2 a): error.html still renders through base.html there, so its
# sidebar may name nothing else.
NAV_READONLY = (("/ui", "Console"),)


def make_templates() -> Jinja2Templates:
    templates = Jinja2Templates(directory=APP_DIR / "templates")
    templates.env.filters.update(when=views.when, took=views.took, exact=views.exact,
                                 day_label=views.day_label, clock=views.clock,
                                 counts_line=views.counts_line, plural=views.plural,
                                 role_words=role_word)    # NEXT 319-F: a role in words (the twin of feed.js roleWords)
    templates.env.globals.update(run_labels=views.RUN_LABELS, stage_labels=views.STAGE_LABELS,
                                 lights=views.LIGHTS, run_label=views.run_label,
                                 stage_label=views.stage_label, light=views.light)
    return templates


def nav_for(path: str, readonly: bool = False) -> list[dict]:
    """The sidebar entries with the one for this page marked; the nav is fixed, so the path
    alone decides and a page cannot forget to say which one it is. In read-only LAN mode the
    only entry is the client view, `/ui`: every other page is a 404 there."""
    items = NAV_READONLY if readonly else NAV
    return [{"href": href, "label": label,
             "active": path == href if href == "/" else path.startswith(href)}
            for href, label in items]


def load_run(run_dir: Path) -> RunState | None:
    """One run folder's run.json, or None: a folder that is not a run, is half-written, or comes
    from an engine version whose run.json we cannot read is not a run we can show."""
    if not run_dir.is_dir() or not RUN_ID_RE.fullmatch(run_dir.name):
        return None
    try:
        return RunState.load(run_dir)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def runs_under(runs_root: Path, site: str) -> list[RunState]:
    """Every readable run of one site, newest first: a run id starts with its start time, so the
    names sort in the order we want. audit.jsonl and junk folders are simply not run ids."""
    base = runs_root / site
    if not base.is_dir():
        return []
    return [run for folder in sorted(base.iterdir(), reverse=True) if (run := load_run(folder))]


def unreadable_runs(runs_root: Path, site: str) -> list[str]:
    """The run ids of one site whose folder holds a run.json this console cannot read (audit item
    7): half-written by a power loss, truncated, written by a newer engine. They are run folders —
    a scan was launched and something went wrong — so every listing names them instead of letting
    them vanish. A run-id folder with no run.json in it is not a run anyone could show."""
    base = runs_root / site
    if not base.is_dir():
        return []
    return [folder.name for folder in sorted(base.iterdir(), reverse=True)
            if RUN_ID_RE.fullmatch(folder.name) and load_run(folder) is None
            and (folder / "run.json").is_file()]


def unreadable_row(run_dir: Path) -> dict:
    """A runs-list row for one of those folders: every key an ordinary row has, emptied, and the one
    fact there is to tell — the state word the pages print as "unreadable run". Nothing else about
    the run is known, so nothing else is claimed: no range, no counts, no start time, which lands the
    row under "Undated". Used by the manager's history and by the manager-less listing alike, so one
    kind of broken run folder cannot look different on two pages."""
    return asdict(RunState(id=run_dir.name, range="", profile="", started="",
                           scanner_ip=None, privileged=False, stages={}, state="unreadable"))


LOGO_ROUTE = "/brand/logo"


def _logo_key(theme: Theme) -> bytes | None:
    """What two sites compare when the console asks whether they carry the same logo: the image's
    own bytes, re-checked on the way (Theme.logo_bytes -> read_logo). None means "this site shows no
    logo", and an unreadable one — gone, or a symlink since the site loaded — says the same, because
    nothing can be worn from it either way."""
    try:
        got = theme.logo_bytes()
    except OSError:
        return None
    return got[0] if got is not None else None


def logo_src(theme: Theme | None) -> str | None:
    """Where a console page loads the theme's logo from: the one cacheable GET /brand/logo,
    versioned by the file's size and mtime so a replaced logo is fetched again. None when there is
    no logo or it is gone (the page then shows the plain product mark). Only a stat, no read: the
    route itself re-checks the file (no symlink, size, magic bytes) when it serves it."""
    if theme is None or theme.logo is None:
        return None
    try:
        if theme.logo.is_symlink():
            return None
        st = theme.logo.stat()
    except OSError:
        return None
    return f"{LOGO_ROUTE}?v={st.st_size:x}-{st.st_mtime_ns:x}"


@dataclass
class Console:
    runs_root: Path
    sites_root: Path
    manager: "ScanManager | None" = None
    templates: Jinja2Templates = field(default_factory=make_templates)
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    readonly: bool = False

    def site_names(self) -> list[str]:
        """Every site we know about: a folder under sites_root, or one that has runs."""
        names: set[str] = set()
        for root in (self.sites_root, self.runs_root):
            if root.is_dir():
                names.update(d.name for d in root.iterdir()
                             if d.is_dir() and NAME_RE.fullmatch(d.name))
        return sorted(names)

    def runs(self, site: str) -> list[RunState]:
        return runs_under(self.runs_root, site)

    def overview(self) -> list[dict]:
        """One row per site for the dashboard: its newest run, what that run found, and why the
        site may not be usable. A site that will not load still gets a row and a reason, and a site
        whose run folder holds a run.json we cannot read says so (`unreadable`), rather than
        counting that run out of existence (audit item 7)."""
        rows = []
        for name in self.site_names():
            row = {"site": name, "display_name": name, "error": None, "run": None,
                   "counts": None, "runs": 0, "unreadable": unreadable_runs(self.runs_root, name)}
            try:
                row["display_name"] = load_site(name, self.sites_root).display_name
            except (SiteError, OSError) as exc:     # a bad or unreadable site is a row, not a 500
                row["error"] = str(exc)
            runs = self.runs(name)
            if runs:
                newest = runs[0]
                row["run"], row["runs"] = newest, len(runs)
                analyse = newest.stages.get("analyse")
                row["counts"] = analyse.counts if analyse is not None else None
            rows.append(row)
        return rows

    def active_run(self) -> "tuple[str, str] | None":
        """The (site, run id) of the scan this console is running, if there is one."""
        return self.manager.active() if self.manager is not None else None

    def look(self) -> tuple[Theme | None, str | None]:
        """The look of the whole console in ONE pass over the sites: (theme, brand).

        theme: the one theme its sites wear. Every site wears one — a site.yml with no `theme:` key
        gets the product default — so only a site that asked for the plain look (`theme: neutral`)
        wears none, and such a site votes on nothing. A site that will not load is ignored, and two
        sites wearing different themes cancel out to the neutral default, so the console never
        guesses whose brand to wear.
        logo: worn only when every site wearing that theme carries that same image. One site's mark
        is not worn for a neighbour that has none of its own, so the theme stays and the logo goes.
        brand: the display name worn in the sidebar with that theme, if every site wearing it
        agrees on one; two sites sharing a theme but not a name leave the product title alone."""
        themes: dict[str, Theme] = {}
        names: dict[str, set[str]] = {}
        logos: dict[str, set[bytes | None]] = {}
        for name in self.site_names():
            try:
                site = load_site(name, self.sites_root)
            except (SiteError, OSError):
                continue
            if site.theme is not None:
                themes.setdefault(site.theme.name, site.theme)
                names.setdefault(site.theme.name, set()).add(site.display_name)
                logos.setdefault(site.theme.name, set()).add(_logo_key(site.theme))
        if len(themes) != 1:
            return None, None
        (theme_name, theme), = themes.items()
        brand, logo = names[theme_name], logos[theme_name]
        agreed = next(iter(logo)) if len(logo) == 1 else None
        return (theme if agreed is not None else replace(theme, logo=None),
                next(iter(brand)) if len(brand) == 1 else None)

    def theme(self) -> Theme | None:
        return self.look()[0]

    def render(self, request: Request, name: str, context: dict, status_code: int = 200):
        theme, brand = self.look()
        context = {"active_run": self.active_run(), "token": self.token,
                   "nav": nav_for(request.url.path, readonly=self.readonly),
                   "readonly": self.readonly,
                   "theme": theme.name if theme else None, "theme_logo": logo_src(theme),
                   "theme_brand": brand, **context}
        if self.readonly:                      # the LAN instance takes no writes: no token key at all
            context.pop("token", None)
        return self.templates.TemplateResponse(request, name, context, status_code=status_code)


def console(request: Request) -> Console:
    return request.app.state.console
