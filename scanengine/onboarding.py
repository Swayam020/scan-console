"""`scan site new` (spec §8d step 1): a site folder that loads, from the one site this repo commits.

The template is `sites/example/`. A new site gets its three scope files copied byte-for-byte, so the
"deny beats allow" and "edit these by hand" comments survive; a `site.yml` generated from the draft;
a commented `rules.yml` stub instead of the example's own rules, whose one role is marked "Example
site only" there and must not ship into every client site (E7); and an empty `engagements/`, which
the example has none of because git does not track an empty folder. Nothing else is copied: no
engagement, no logo, no `env.json` — the environment descriptor is `scan doctor`'s to write.

Every refusal is an OnboardingError, raised while no folder exists yet, so a refused draft leaves
nothing behind: the site is assembled in a hidden folder beside its target and replaced in once every
file it must hold is there, which covers the refusals made while the files are being copied as well as
the ones made before a byte is written. The folder that is written is then read back through
`load_site`, which stays the one definition of a valid site. Like every other refusal here it is a
ValueError, so `scan` answers one line and exit 2.
"""
import ipaddress
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from scanengine.scope import Scope
from scanengine.site import NAME_RE, REPO_ROOT, SCOPE_FILES, SIEM_TYPES, SiteError, _report_text_fits, load_site

TEMPLATE_SITE = "example"           # the committed site a new one is made from
# Read from this checkout and not from sites_dir(): the template ships with the product, so a
# deployment that keeps its client sites elsewhere still copies the example this repo commits.
TEMPLATE_DIR = REPO_ROOT / "sites" / TEMPLATE_SITE
WAZUH = "wazuh"                     # the one siem type with a host and a credential to name

# The first line of a scope.allow `scan scope propose --write` wrote (Z0.1): the one sign that the
# file is the command's to rewrite. A file without it on its first line is a person's, and is
# rewritten only with --replace (Review Focus 4).
PROPOSED_MARK = "# written by scan scope propose"
PROPOSED_NOTE = ("# This machine's own network, as scan scope propose found it. One CIDR per line; '#' starts\n"
                 "# a comment. Deny beats allow. To keep a hand edit, delete the first line: scan scope\n"
                 "# propose --write then refuses this file without --replace.\n")
TEMPLATE_REFUSAL = (f"sites/{TEMPLATE_SITE} is the template: make a site of your own with "
                    f"scan site new")
MANAGED_REFUSAL = "a managed site: use its engagement"   # D-26 [R:M6]
NO_NETWORK = "no network to propose: connect this machine to the network you want to scan"
ONE_NETWORK = "one network per scan for now: drop the others with --remove CIDR"   # ONECLICK-2 F

# `scan site new` and `scan quickstart` defaults (Z0.4): what a free/internal user is never asked
LOCALTIME = Path("/etc/localtime")      # a link into a zoneinfo tree on Linux and macOS
FALLBACK_TIMEZONE = "UTC"
DEFAULT_NUCLEI_TEMPLATES = "~/nuclei-templates"     # kept as written: site.yml expands `~` on load
DEFAULT_SIEM = "none"                   # SIEM access is an optional add-on (siem: none works)

SITE_YML_NOTE = ("# Site config written by `scan site new`; edit it by hand from here.\n"
                 "# It holds no secrets. Every key this file may carry, and what it does, is\n"
                 "# described in sites/example/site.yml.\n")


class OnboardingError(ValueError):
    pass


def _already_there(d: Path) -> OnboardingError:
    """The one refusal a folder in the sites root deserves, said the same whether it was there when
    the command looked or appeared while the site was being assembled beside it: this command never
    overwrites, and the second message is the one that tells an operator a site of that name exists."""
    return OnboardingError(f"{d}: site folder already exists; scan site new never overwrites")


@dataclass(frozen=True)
class SiteDraft:
    """What `scan site new` asks a person, and nothing it could work out for itself. The two report
    strings fall back to the display name, the SIEM host and credential file to nothing (right for a
    site with no SIEM, refused for one with a wazuh). What it does not hold is the point:
    `intensity`, `coverage` and `theme` are left out of the generated file, so a site
    created today inherits the product's defaults for them rather than this date's values."""
    name: str
    display_name: str
    timezone: str
    siem_type: str
    nuclei_templates: str
    siem_host: str | None = None
    credential_file: str | None = None
    report_org: str | None = None
    report_footer: str | None = None
    created: str | None = None      # ISO 8601 with an offset; written to site.yml when set (QSPN-N5-25N)


def _checked(draft: SiteDraft) -> None:
    """Every refusal a draft can deserve, while no folder exists yet. The name's own refusal is the
    wording load_site uses, so a name that is not one reads the same however it got here; and the
    timezone is asked of this host — the host that will run the scan — rather than of a list the
    product keeps."""
    if not isinstance(draft.name, str) or not NAME_RE.fullmatch(draft.name):
        raise OnboardingError(f"invalid site name {draft.name!r}: site name must match "
                              f"{NAME_RE.pattern}")
    if draft.siem_type not in SIEM_TYPES:
        raise OnboardingError(f"siem type {draft.siem_type!r} is not one of "
                              f"{' or '.join(SIEM_TYPES)}")
    try:
        ZoneInfo(draft.timezone)
    except (KeyError, ValueError, ZoneInfoNotFoundError) as exc:
        raise OnboardingError(f"{draft.timezone!r} is not a timezone this host knows") from exc
    missing = [flag for flag, value in (("--siem-host", draft.siem_host),
                                        ("--credential-file", draft.credential_file)) if not value]
    if draft.siem_type == WAZUH and missing:
        raise OnboardingError(f"siem type {WAZUH} needs {' and '.join(missing)}: the SIEM to read "
                              f"and the file its credential is in")
    # NEXT 309: the footer site_yml_text writes (the org, itself the display name, when none is given) must fit the cap
    # load_site holds it to, in load_site's own words, or the folder would be written and then refused
    # pen 1 Dec: and the org it writes (--report-org, else the display name) the org cap, checked first
    for key, text, hint in (("org", draft.report_org or draft.display_name,
                             "pass a shorter --report-org (it defaults to --display-name)"),
                            ("footer", draft.report_footer or draft.report_org or draft.display_name,
                             "pass a shorter --report-footer (it defaults to --report-org, then --display-name)")):
        try:
            _report_text_fits(key, text, "site.yml")
        except SiteError as exc:
            raise OnboardingError(f"{exc}; {hint}") from None


def site_yml_text(draft: SiteDraft) -> str:
    """The `site.yml` this draft describes: the keys the command can be told, and only those —
    `load_site` requires every one of them and gives the rest its product defaults."""
    siem = {"type": draft.siem_type}
    if draft.siem_type == WAZUH:
        siem["host"] = draft.siem_host
        siem["credential_file"] = draft.credential_file
    org = draft.report_org or draft.display_name
    cfg = {"name": draft.name, "display_name": draft.display_name, "timezone": draft.timezone,
           "siem": siem, "nuclei_templates": draft.nuclei_templates,
           "report": {"org": org, "footer": draft.report_footer or org}}
    if draft.created:
        cfg["created"] = draft.created
    return SITE_YML_NOTE + yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)


def rules_yml_stub() -> str:
    """The `rules.yml` a new site starts with: comments, and no rules at all (E7).

    The example's one role is its own, so it is copied into no site; a new one is told the syntax
    and left to fill it in from what its own unknown devices show (spec §8d step 4)."""
    return ("# This site's own rules, layered over the product defaults in config/rules.yml.\n"
            "# Empty as created: put in it what THIS network shows, and nothing else.\n"
            "#\n"
            "# roles:    evaluated before the product defaults. A role labels a device by what it\n"
            "#           answers with, e.g.\n"
            "#             - role: printer\n"
            "#               when: { ports_any: [9100] }\n"
            "# rules:    findings of your own, each { id, severity, title, when }. An id a\n"
            "#           product rule already uses replaces that rule where it sits.\n"
            "# disable:  product rule ids this site never wants, listed by id.\n"
            "#\n"
            "# The syntax in use is in sites/example/rules.yml; the console's unknown-device list\n"
            "# is what says what belongs here.\n")


def new_site(root: Path, draft: SiteDraft, *, template: Path | None = None) -> Path:
    """Write `root/<draft.name>` as a site, from the committed example, and return its folder.

    The scope files are copied verbatim, so the notes a person edits them by are the example's own;
    `site.yml` is generated, since a name, an org and a SIEM differ per client; `rules.yml` is the
    stub. The folder is then loaded the way any site is, so this command cannot accept a site the
    engine would refuse to run, and a refusal from the loader leaves the folder there to edit.

    The site is built in a hidden folder beside its target and replaced in, because a template that is
    missing one of its files — a checkout caught mid-`git pull`, an example someone was editing — is a
    refusal the operator can fix and re-run, and a half-copied folder in the sites root would answer
    the second attempt with "site folder already exists" instead of the template's own sentence. A
    refusal from the loader is the exception: by then the folder is a site, and the docstring above
    promises it stays for editing. `os.replace` is the idiom every other artefact here is written with
    (`scanengine/environment.py`: `write`), and onto a folder another `scan site new` filled while
    these files were copied it refuses rather than discarding it — the operator gets the refusal they
    got before, and this call's own half-built folder is the only thing removed."""
    _checked(draft)
    root = Path(root)
    d = root / draft.name
    if d.exists():
        raise _already_there(d)
    src = Path(template) if template is not None else TEMPLATE_DIR
    # a leading dot is a name no site can have (`site.NAME_RE`), so a leftover of a killed attempt
    # could never be listed as a site of its own
    tmp = root / f".{draft.name}.new"
    if tmp.exists():
        shutil.rmtree(tmp)                                  # an earlier attempt that died mid-copy
    tmp.mkdir(parents=True)
    try:
        for fname in SCOPE_FILES:
            try:
                shutil.copyfile(src / fname, tmp / fname)
            except FileNotFoundError as exc:
                raise OnboardingError(f"{src}: no {fname} to copy from the "
                                      f"{TEMPLATE_SITE} template") from exc
        (tmp / "site.yml").write_text(site_yml_text(draft), encoding="utf-8")
        (tmp / "rules.yml").write_text(rules_yml_stub(), encoding="utf-8")
        (tmp / "engagements").mkdir()
        os.rename(tmp, d)
    except (OSError, OnboardingError):              # a missing template, a full disk, a lost race
        shutil.rmtree(tmp, ignore_errors=True)      # nothing of ours is left behind
        if d.is_dir():                              # someone else's folder won the race: say so
            raise _already_there(d) from None
        raise
    load_site(draft.name, root=root)
    return d


def host_timezone(localtime: Path | None = None) -> tuple[str, str | None]:
    """This host's timezone, read from where /etc/localtime points (`.../zoneinfo/Area/City`, a
    leading `posix/` or `right/` subtree dropped), and None; or UTC and a note saying so when the
    link names no zone this host knows. A /etc/localtime that is a copied file, not a link, names
    no zone: it stays UTC with the note (the operator sets site.yml's timezone)."""
    link = Path(localtime) if localtime is not None else LOCALTIME
    target = str(link.resolve())
    name = target.split("zoneinfo/", 1)[1] if "zoneinfo/" in target else ""
    for tree in ("posix/", "right/"):
        name = name.removeprefix(tree)
    if name:
        try:
            ZoneInfo(name)
            return name, None
        except (KeyError, ValueError, ZoneInfoNotFoundError):
            pass
    return FALLBACK_TIMEZONE, (f"this host's timezone could not be read from {link}: "
                               f"{FALLBACK_TIMEZONE} is used; change it in site.yml")


def next_steps(site_dir: Path) -> list[str]:
    """What to do with a site that has just been created, in the order that works.

    The free/internal path first (Z0.4): `scan quickstart` proposes this machine's own network,
    shows it with the token and scans once that token is given back. Then the managed path, and
    there the scope file first, and not as a courtesy: `scan engagement new` binds the three scope files'
    hash (`scanengine/engagement.py:254`) and refuses a range outside `scope.allow`, so an approval
    written over the copied example range is refused once that file is edited, and a run inside the
    range it bound is refused once the range has been replaced. The addresses named are read back
    out of the file just copied, so no network value sits in the product."""
    name = Path(site_dir).name
    allowed = ", ".join(str(net) for net in Scope.load(site_dir).allow)
    edit = f"edit sites/{name}/scope.allow, scope.deny and scope.fragile"
    copied = (f"the copied example allows {allowed} only" if allowed
              else "the copied example allows nothing yet")
    return [f"scan quickstart --site {name}   (free/internal: proposes this machine's network, "
            f"shows it with a token, scans once you give the token back)",
            "or, for a managed client with a signed engagement:",
            f"{edit}: {copied}",
            f"scan doctor --site {name} --detect",
            f"scan engagement new --site {name} --id ID --approver-name N --approver-role R "
            f"--approver-email E --ranges {allowed or 'CIDR'} --profiles quick --from ISO --to ISO",
            f"scan run --site {name} --engagement ID --range CIDR --profile quick"]


# -- scan scope propose --write (Z0.1) ---------------------------------------------------------------

def template_refusal(site_dir: Path) -> str | None:
    """The refusal a write into the committed template, or a folder named like it, deserves [R:M10]."""
    d = Path(site_dir)
    if d.name == TEMPLATE_SITE or d.resolve() == TEMPLATE_DIR.resolve():
        return TEMPLATE_REFUSAL
    return None


def _comment_header(text: str) -> str:
    """A scope file's leading '#' lines: what it says about itself, and none of its entries."""
    out = []
    for line in text.splitlines(keepends=True):
        if not line.startswith("#"):
            break
        out.append(line if line.endswith("\n") else line + "\n")
    return "".join(out)


def proposed_allow_text(cidrs: tuple[str, ...]) -> str:
    """The scope.allow `write_proposed_scope` writes: the mark, the note, one CIDR per line."""
    return PROPOSED_MARK + "\n" + PROPOSED_NOTE + "".join(f"{c}\n" for c in cidrs)


def _ours_to_rewrite(allow: Path) -> bool:
    """Empty, the template's own copy (read now, never remembered), or a file this command wrote."""
    if not allow.exists():
        return True
    data = allow.read_bytes()
    if not data.strip():
        return True
    template = TEMPLATE_DIR / "scope.allow"
    if template.is_file() and data == template.read_bytes():
        return True
    lines = data.decode("utf-8", errors="replace").splitlines()
    return bool(lines) and lines[0] == PROPOSED_MARK


def _replace_text(f: Path, text: str) -> None:
    """`f` holds `text` afterwards, or holds what it held: a temporary file beside it, synced, then
    `os.replace`. The old file's mode is kept (a new one is 0644), so whoever read it still can."""
    mode = stat.S_IMODE(f.stat().st_mode) if f.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=f.parent, prefix=f".{f.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, f)
    except BaseException:  # broad: remove the temp file on any failure, then re-raise
        Path(tmp).unlink(missing_ok=True)
        raise


def write_proposed_scope(site_dir: Path, cidrs: tuple[str, ...], *, replace: bool) -> None:
    """Write `cidrs` as this site's scope.allow, the way `scan scope propose --write` does.

    Refused on the template [R:M10] and on a managed site (any `engagements/*.yml`, D-26 [R:M6]),
    `replace` or not, and for anything but one network (ONECLICK-2 F). Allowed over an allow file
    that is empty, the template's own copy, or one this command wrote (its first line is
    PROPOSED_MARK); any other is a person's and is overwritten only with `replace=True`. A scope.deny
    or scope.fragile that is still the template's copy is cut to its comment header (the template's
    gateway and printer lines are documentation addresses, not this network's, and must never be
    bound into an acknowledgement); any other deny or fragile file is kept as it is. `no_deny_list`
    is never written (ONECLICK-2 G): an empty deny stays the warning it is. scope.allow is replaced
    first, so a write that stops after it leaves the template's deny and fragile in place: narrower,
    never wider. A file that already holds what it would be given is left alone. The site is then
    loaded, so a write the engine would refuse is said here."""
    d = Path(site_dir)
    refusal = template_refusal(d)
    if refusal:
        raise OnboardingError(refusal)
    if any((d / "engagements").glob("*.yml")):
        raise OnboardingError(MANAGED_REFUSAL)
    if not cidrs:
        raise OnboardingError(NO_NETWORK)
    if len(cidrs) != 1:
        raise OnboardingError(ONE_NETWORK)
    nets = []
    for c in cidrs:
        try:
            nets.append(str(ipaddress.IPv4Network(c, strict=True)))
        except ValueError as exc:
            raise OnboardingError(f"{c!r} is not a network address: {exc}") from None
    allow = d / "scope.allow"
    if not replace and not _ours_to_rewrite(allow):
        raise OnboardingError(f"{allow}: not written by scan scope propose (its first line is not "
                              f"{PROPOSED_MARK!r}): a scope someone edited by hand; nothing written. "
                              f"To overwrite it, run scan scope propose --site {d.name} --write --replace; to keep it, "
                              f"scan it with scan run --site {d.name}")
    text = proposed_allow_text(tuple(nets))
    if not (allow.exists() and allow.read_bytes() == text.encode("utf-8")):
        _replace_text(allow, text)
    for fname in ("scope.deny", "scope.fragile"):
        f, template = d / fname, TEMPLATE_DIR / fname
        if f.exists() and template.is_file() and f.read_bytes() == template.read_bytes():
            _replace_text(f, _comment_header(template.read_text(encoding="utf-8")))
    load_site(d.name, root=d.parent)
